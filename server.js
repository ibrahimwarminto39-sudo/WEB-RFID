// ================= ABSENSI RFID - SERVER (Vercel + Upstash Redis) =================
// Perubahan dari versi file JSON:
//  - Semua data (kartu, riwayat, WiFi, status alat) disimpan di Upstash Redis, bukan file.
//  - Sesi login memakai cookie bertanda tangan (tanpa memori server), jadi aman di Vercel.
//  - Penghitung salah-password disimpan di Redis.
//  - Tanggal & jam dipaksa zona WIB (Vercel memakai UTC).
//  - Saat database masih kosong, data lama dari users.json / logs.json / wifi.json disalin otomatis.
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');
const { Redis } = require('@upstash/redis');

// ---------- .env (untuk dijalankan di komputer sendiri) ----------
try {
  fs.readFileSync(path.join(__dirname, '.env'), 'utf8').split(/\r?\n/).forEach(l => {
    const m = l.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (m && process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  });
} catch (e) {}

const ADMIN_USER = process.env.ADMIN_USER;
const ADMIN_PASS = process.env.ADMIN_PASS;
const SESSION_SECRET = process.env.SESSION_SECRET;
const DEVICE_KEY = process.env.DEVICE_KEY || '';
const PORT = parseInt(process.env.PORT, 10) || 3000;

if (!ADMIN_USER || !ADMIN_PASS || !SESSION_SECRET) {
  console.error('ERROR: isi ADMIN_USER, ADMIN_PASS, dan SESSION_SECRET di file .env / Environment Variables');
  process.exit(1);
}

// ---------- database (Upstash Redis) ----------
// Vercel menamai variabelnya KV_REST_API_URL / KV_REST_API_TOKEN, Upstash menamai UPSTASH_REDIS_REST_*.
const REDIS_URL = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
const REDIS_TOKEN = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;
const redis = (REDIS_URL && REDIS_TOKEN) ? new Redis({ url: REDIS_URL, token: REDIS_TOKEN }) : null;

const WIB = 'Asia/Jakarta';
const MAKS_LOG = 3000;                 // jumlah riwayat yang disimpan
const OFFLINE_MS = 75000;              // alat dianggap offline jika tidak ada heartbeat 75 detik
const DUA_HARI = 2 * 24 * 60 * 60;     // umur kunci harian di Redis (detik)

const normUid = u => String(u || '').toUpperCase().replace(/[^0-9A-F]/g, '');
const uidValid = u => /^[0-9A-F]{8,20}$/.test(u);
const tanggalHariIni = (d = new Date()) => d.toLocaleDateString('sv-SE', { timeZone: WIB });
const jamSekarang = (d = new Date()) => d.toLocaleTimeString('id-ID', { hourCycle: 'h23', timeZone: WIB });
const persen = rssi => Math.max(0, Math.min(100, 2 * (rssi + 100)));
const kualitas = p => (p >= 70 ? 'Bagus' : p >= 40 ? 'Sedang' : 'Lemah');

function bacaFile(nama, def) {
  try { return JSON.parse(fs.readFileSync(path.join(__dirname, nama), 'utf8')); } catch (e) { return def; }
}

function normalisasiUsers(d) {
  let list;
  if (Array.isArray(d)) {
    list = d.map(k => ({ uid: normUid(k.uid || k.id), nama: String(k.nama || k.name || '') }));
  } else {
    list = Object.entries(d || {}).map(([uid, v]) => ({
      uid: normUid(uid),
      nama: typeof v === 'string' ? v : String((v && (v.nama || v.name)) || '')
    }));
  }
  return list.filter(k => k.uid);
}

async function ambilUsers() { const u = await redis.get('users'); return Array.isArray(u) ? u : []; }
async function ambilWifi() { const w = await redis.get('wifi'); return Array.isArray(w) ? w : []; }

// Riwayat disimpan sebagai daftar Redis, TERBARU di depan.
async function semuaLog() {
  const l = await redis.lrange('logs', 0, -1);
  return Array.isArray(l) ? l : [];
}
async function tulisSemuaLog(daftar) {
  const t = redis.multi();
  t.del('logs');
  for (let i = 0; i < daftar.length; i += 500) t.rpush('logs', ...daftar.slice(i, i + 500));
  await t.exec();
}

// Hitung ulang status terakhir per kartu & statistik HARI INI dari daftar riwayat (terbaru di depan).
async function segarkanHariIni(daftar) {
  const tgl = tanggalHariIni();
  const lama = await redis.keys('last:' + tgl + ':*');
  const t = redis.multi();
  if (lama.length) t.del(...lama);
  const peta = {};
  const stat = { total: 0, masuk: 0, keluar: 0 };
  for (const l of daftar) {
    if (l.tanggal !== tgl) continue;
    stat.total++;
    if (l.status === 'MASUK') stat.masuk++;
    if (l.status === 'KELUAR') stat.keluar++;
    if (l.status !== 'TIDAK DIKENAL' && !(l.uid in peta)) peta[l.uid] = l.status;
  }
  for (const [uid, st] of Object.entries(peta)) t.set('last:' + tgl + ':' + uid, st, { ex: DUA_HARI });
  t.set('stat:' + tgl, stat, { ex: DUA_HARI });
  await t.exec();
}

async function perbaruiNamaLog(uid, nama, tandaiDikenal) {
  const semua = await semuaLog();
  let ubah = false;
  semua.forEach(l => {
    if (l.uid === uid) {
      l.nama = nama;
      if (tandaiDikenal && l.status === 'TIDAK DIKENAL') l.dikenal = true;
      ubah = true;
    }
  });
  if (ubah) await tulisSemuaLog(semua);
}

// ---------- persiapan awal (sekali per instance): salin data lama bila database kosong ----------
let siap = null;
function siapkan() {
  if (!redis) {
    return Promise.reject(new Error('Database belum disiapkan: isi KV_REST_API_URL dan KV_REST_API_TOKEN (atau UPSTASH_REDIS_REST_URL dan UPSTASH_REDIS_REST_TOKEN)'));
  }
  if (!siap) siap = migrasiAwal().catch(err => { siap = null; throw err; });
  return siap;
}

async function migrasiAwal() {
  const pertama = await redis.set('seeded', '1', { nx: true });
  if (!pertama) return;                    // sudah pernah disalin
  try {
    const users = normalisasiUsers(bacaFile('users.json', []));
    const wifi = bacaFile('wifi.json', []);
    const logs = bacaFile('logs.json', []);
    if (users.length) await redis.set('users', users);
    if (Array.isArray(wifi) && wifi.length) await redis.set('wifi', wifi);
    if (Array.isArray(logs) && logs.length) {
      const terbaruDulu = logs.slice(-MAKS_LOG).reverse();
      await tulisSemuaLog(terbaruDulu);
      await segarkanHariIni(terbaruDulu);
    }
    console.log('Data lama disalin ke Redis');
  } catch (err) {
    await redis.del('seeded');
    throw err;
  }
}

// ---------- sesi login (cookie bertanda tangan, tanpa memori server) ----------
const SESSION_MS = 12 * 60 * 60 * 1000;
const MAX_GAGAL = 5;
const KUNCI_S = 5 * 60;

const sign = s => crypto.createHmac('sha256', SESSION_SECRET).update(s).digest('hex');
const sama = (a, b) => {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
};
function buatSesi() {
  const isi = (Date.now() + SESSION_MS) + '.' + crypto.randomBytes(12).toString('hex');
  return isi + '.' + sign(isi);
}
function ambilCookie(req, nama) {
  const c = req.headers.cookie || '';
  for (const p of c.split(';')) {
    const i = p.indexOf('=');
    if (i > 0 && p.slice(0, i).trim() === nama) return decodeURIComponent(p.slice(i + 1).trim());
  }
  return '';
}
function sudahLogin(req) {
  const p = ambilCookie(req, 'sid').split('.');
  if (p.length !== 3) return false;
  const [exp, rnd, sig] = p;
  if (!sama(sign(exp + '.' + rnd), sig)) return false;
  return Number(exp) > Date.now();
}

// ---------- app ----------
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', true);            // di belakang Vercel: ambil IP & https asli
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));

const aman = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const mauJson = req => req.is('json') || (req.headers.accept || '').includes('application/json') || req.path.startsWith('/api/');

// pastikan database siap sebelum jalur yang memakainya
app.use(aman(async (req, res, next) => {
  if (req.path.startsWith('/api/') || (req.method === 'POST' && req.path === '/login')) await siapkan();
  next();
}));

// ----- login / logout -----
app.get('/login', (req, res) => {
  if (sudahLogin(req)) return res.redirect('/');
  res.sendFile(path.join(__dirname, 'views', 'login.html'));
});

app.post('/login', aman(async (req, res) => {
  const kg = 'gagal:' + (req.ip || 'x');
  const balas = (kode, pesan) =>
    req.is('json') ? res.status(kode).json({ ok: false, error: pesan }) : res.redirect('/login?error=1');

  const n = Number(await redis.get(kg)) || 0;
  if (n >= MAX_GAGAL) {
    const ttl = await redis.ttl(kg);
    const menit = Math.max(1, Math.ceil((ttl > 0 ? ttl : KUNCI_S) / 60));
    return balas(429, 'Terlalu banyak percobaan. Coba lagi ' + menit + ' menit lagi.');
  }
  const { username, password } = req.body || {};
  const ok = sama(username || '', ADMIN_USER) && sama(password || '', ADMIN_PASS);
  if (!ok) {
    const c = await redis.incr(kg);
    if (c === 1 || c >= MAX_GAGAL) await redis.expire(kg, KUNCI_S);
    return balas(401, 'Username atau password salah');
  }
  await redis.del(kg);
  res.setHeader('Set-Cookie', 'sid=' + buatSesi() + '; HttpOnly; SameSite=Lax; Path=/' + (req.secure ? '; Secure' : '') + '; Max-Age=' + SESSION_MS / 1000);
  if (req.is('json')) return res.json({ ok: true, redirect: '/' });
  res.redirect('/');
}));

function keluar(req, res) {
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  if (req.method === 'POST' && mauJson(req)) return res.json({ ok: true });
  res.redirect('/login');
}
app.post('/logout', keluar);
app.get('/logout', keluar);

// ----- jalur ESP8266 (tanpa login) -----
app.all('/api/heartbeat', aman(async (req, res) => {
  const q = { ...req.query, ...(req.body || {}) };
  await redis.set('device', {
    ssid: String(q.ssid || '').slice(0, 64),
    rssi: parseInt(q.rssi, 10) || 0,
    ip: String(q.ip || req.ip || '').slice(0, 45),
    rfid: parseInt(q.rfid, 10) ? 1 : 0,
    lastSeen: Date.now()
  });
  res.type('text').send('OK');
}));

app.all('/api/scan', aman(async (req, res) => {
  const q = { ...req.query, ...(req.body || {}) };
  const uid = normUid(q.uid);
  if (!uidValid(uid)) return res.status(400).type('text').send('UID TIDAK VALID');

  const sekarang = new Date();
  const tgl = tanggalHariIni(sekarang);
  const [usersRaw, lastRaw, statRaw] = await redis.mget('users', 'last:' + tgl + ':' + uid, 'stat:' + tgl);
  const users = Array.isArray(usersRaw) ? usersRaw : [];
  const user = users.find(u => u.uid === uid);

  let status;
  if (!user) status = 'TIDAK DIKENAL';
  else status = lastRaw === 'MASUK' ? 'KELUAR' : 'MASUK';

  const stat = (statRaw && typeof statRaw === 'object') ? statRaw : { total: 0, masuk: 0, keluar: 0 };
  stat.total = (stat.total || 0) + 1;
  if (status === 'MASUK') stat.masuk = (stat.masuk || 0) + 1;
  if (status === 'KELUAR') stat.keluar = (stat.keluar || 0) + 1;

  const entri = {
    id: crypto.randomBytes(6).toString('hex'),
    uid,
    nama: user ? user.nama : '',
    status,
    dikenal: !!user,
    tanggal: tgl,
    jam: jamSekarang(sekarang),
    waktu: sekarang.toISOString()
  };

  const t = redis.multi();
  t.lpush('logs', entri);
  t.ltrim('logs', 0, MAKS_LOG - 1);
  t.set('stat:' + tgl, stat, { ex: DUA_HARI });
  if (user) t.set('last:' + tgl + ':' + uid, status, { ex: DUA_HARI });
  await t.exec();

  if (user) res.setHeader('X-Nama', encodeURIComponent(user.nama));
  res.type('text').send(status);
}));

// ----- jalur ESP8266 dengan DEVICE_KEY -----
function cekKunci(req, res, next) {
  const k = req.query.key || req.query.k || req.query.devkey || req.query.device_key || req.headers['x-device-key'] || '';
  if (!DEVICE_KEY || sama(k, DEVICE_KEY)) return next();
  res.status(403).json({ error: 'Kunci perangkat salah' });
}
app.get('/api/device/config', cekKunci, aman(async (req, res) => {
  const [users, wifi] = await Promise.all([ambilUsers(), ambilWifi()]);
  res.json({
    users: users.map(u => ({ uid: u.uid, nama: u.nama })),
    wifi: wifi.map(w => ({ ssid: w.ssid, password: w.password }))
  });
}));
app.get('/api/device/nama', cekKunci, aman(async (req, res) => {
  const users = await ambilUsers();
  const u = users.find(x => x.uid === normUid(req.query.uid));
  res.type('text').send(u ? u.nama : '');
}));
app.get('/api/device/wifi', cekKunci, aman(async (req, res) => {
  const wifi = await ambilWifi();
  res.json(wifi.map(w => ({ ssid: w.ssid, password: w.password })));
}));

// ----- wajib login untuk selain di atas -----
app.use((req, res, next) => {
  if (sudahLogin(req)) return next();
  if (req.path.startsWith('/api/')) {
    console.log('[DITOLAK - jalur tidak dikenal/belum login]', req.method, req.originalUrl.replace(/(key|k|devkey|device_key)=[^&]*/g, '$1=***'));
    return res.status(401).json({ error: 'Belum login' });
  }
  res.redirect('/login');
});

// ----- data dashboard -----
app.get('/api/data', aman(async (req, res) => {
  const tgl = tanggalHariIni();
  const [[deviceRaw, usersRaw, wifiRaw, statRaw], logs] = await Promise.all([
    redis.mget('device', 'users', 'wifi', 'stat:' + tgl),
    redis.lrange('logs', 0, 299)
  ]);
  const dev = deviceRaw || { ssid: '', rssi: 0, ip: '', rfid: 0, lastSeen: 0 };
  const users = Array.isArray(usersRaw) ? usersRaw : [];
  const wifi = Array.isArray(wifiRaw) ? wifiRaw : [];
  const stat = statRaw || { total: 0, masuk: 0, keluar: 0 };
  const terbaru = Array.isArray(logs) ? logs : [];

  const online = dev.lastSeen > 0 && Date.now() - dev.lastSeen < OFFLINE_MS;
  const p = persen(dev.rssi);
  res.json({
    device: {
      online,
      ssid: dev.ssid,
      rssi: dev.rssi,
      persen: p,
      kualitas: kualitas(p),
      ip: dev.ip,
      rfid: dev.rfid,
      lastSeen: dev.lastSeen
    },
    hariIni: { total: stat.total || 0, masuk: stat.masuk || 0, keluar: stat.keluar || 0 },
    terakhir: terbaru[0] || null,
    logs: terbaru,
    users,
    wifi: wifi.map(w => ({ ssid: w.ssid, terhubung: online && w.ssid === dev.ssid }))
  });
}));

// ----- hapus riwayat -----
app.delete('/api/logs/:id', aman(async (req, res) => {
  const semua = await semuaLog();
  const sisa = semua.filter(l => l.id !== req.params.id);
  if (sisa.length !== semua.length) {
    await tulisSemuaLog(sisa);
    await segarkanHariIni(sisa);
  }
  res.json({ terhapus: semua.length - sisa.length });
}));
// hapus semua riwayat milik satu UID (kartu tidak dikenal)
app.delete('/api/logs/uid/:uid', aman(async (req, res) => {
  const uid = normUid(req.params.uid);
  const semua = await semuaLog();
  const sisa = semua.filter(l => l.uid !== uid);
  if (sisa.length !== semua.length) {
    await tulisSemuaLog(sisa);
    await segarkanHariIni(sisa);
  }
  res.json({ terhapus: semua.length - sisa.length });
}));
app.delete('/api/logs', aman(async (req, res) => {
  const semua = await semuaLog();
  await tulisSemuaLog([]);
  await segarkanHariIni([]);
  res.json({ terhapus: semua.length });
}));

// ----- kartu terdaftar -----
app.get('/api/users', aman(async (req, res) => res.json(await ambilUsers())));
app.get('/api/kartu-kelola', aman(async (req, res) => res.json(await ambilUsers())));

app.post('/api/users', aman(async (req, res) => {
  const uid = normUid(req.body && req.body.uid);
  const nama = String((req.body && req.body.nama) || '').trim().slice(0, 40);
  if (!uidValid(uid)) return res.status(400).json({ error: 'UID harus 8-20 karakter (0-9, A-F)' });
  if (!nama) return res.status(400).json({ error: 'Nama wajib diisi' });
  const users = await ambilUsers();
  const ada = users.find(u => u.uid === uid);
  if (ada) ada.nama = nama; else users.push({ uid, nama });
  await redis.set('users', users);
  await perbaruiNamaLog(uid, nama, true);
  res.json({ ok: true });
}));
app.put('/api/users/:uid', aman(async (req, res) => {
  const uid = normUid(req.params.uid);
  const nama = String((req.body && req.body.nama) || '').trim().slice(0, 40);
  const users = await ambilUsers();
  const u = users.find(x => x.uid === uid);
  if (!u) return res.status(404).json({ error: 'Kartu tidak ditemukan' });
  if (!nama) return res.status(400).json({ error: 'Nama wajib diisi' });
  u.nama = nama;
  await redis.set('users', users);
  await perbaruiNamaLog(uid, nama, false);
  res.json({ ok: true });
}));

// hapus satu kartu tersimpan
app.delete('/api/users/:uid', aman(async (req, res) => {
  const uid = normUid(req.params.uid);
  const users = await ambilUsers();
  const sisa = users.filter(u => u.uid !== uid);
  await redis.set('users', sisa);
  res.json({ terhapus: users.length - sisa.length });
}));

// hapus banyak kartu / semua kartu tersimpan
app.post('/api/kartu-hapus', aman(async (req, res) => {
  const users = await ambilUsers();
  let sisa;
  if (req.body && req.body.semua === true) {
    sisa = [];
  } else if (req.body && Array.isArray(req.body.uids)) {
    const h = new Set(req.body.uids.map(normUid));
    sisa = users.filter(u => !h.has(u.uid));
  } else {
    return res.status(400).json({ error: 'Data tidak valid' });
  }
  await redis.set('users', sisa);
  res.json({ terhapus: users.length - sisa.length, sisa: sisa.length });
}));

// ----- WiFi tersimpan (password tidak pernah dikirim ke browser) -----
app.get('/api/wifi', aman(async (req, res) => {
  const [dev, wifi] = await Promise.all([redis.get('device'), ambilWifi()]);
  const d = dev || { ssid: '', lastSeen: 0 };
  const online = d.lastSeen > 0 && Date.now() - d.lastSeen < OFFLINE_MS;
  res.json(wifi.map(w => ({ ssid: w.ssid, terhubung: online && w.ssid === d.ssid })));
}));
app.post('/api/wifi', aman(async (req, res) => {
  const ssid = String((req.body && (req.body.ssid || req.body.nama)) || '').trim().slice(0, 32);
  const password = String((req.body && req.body.password) || '').slice(0, 63);
  if (!ssid) return res.status(400).json({ error: 'Nama WiFi wajib diisi' });
  if (password && password.length < 8) return res.status(400).json({ error: 'Password minimal 8 karakter' });
  const wifi = await ambilWifi();
  const ada = wifi.find(w => w.ssid === ssid);
  if (ada) {
    ada.password = password;
  } else {
    if (wifi.length >= 5) return res.status(400).json({ error: 'Maksimal 5 WiFi tersimpan' });
    wifi.push({ ssid, password });
  }
  await redis.set('wifi', wifi);
  res.json({ ok: true });
}));
app.delete('/api/wifi/:ssid', aman(async (req, res) => {
  const wifi = await ambilWifi();
  const sisa = wifi.filter(w => w.ssid !== req.params.ssid);
  await redis.set('wifi', sisa);
  res.json({ terhapus: wifi.length - sisa.length });
}));

// ----- halaman -----
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

app.use((req, res) => res.status(404).send('Tidak ditemukan'));

// ----- penanganan error (supaya penyebabnya tercatat di Vercel Logs) -----
app.use((err, req, res, next) => {
  console.error('ERROR', req.method, req.path, '-', err && err.message ? err.message : err);
  if (res.headersSent) return next(err);
  if (req.path.startsWith('/api/')) return res.status(500).type('text').send('Kesalahan server');
  res.status(500).send('Kesalahan server');
});

// ----- jalankan -----
module.exports = app;                      // dipakai Vercel

if (require.main === module) {             // dijalankan langsung di komputer: node server.js
  app.listen(PORT, '0.0.0.0', () => {
    console.log('Dashboard: http://localhost:' + PORT);
    Object.values(os.networkInterfaces()).flat()
      .filter(i => i && i.family === 'IPv4' && !i.internal)
      .forEach(i => console.log('IP untuk ESP8266 (SERVER_URL): http://' + i.address + ':' + PORT));
  });
}
