// ================= ABSENSI RFID - SERVER LENGKAP =================
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');

// ---------- .env ----------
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
  console.error('ERROR: isi ADMIN_USER, ADMIN_PASS, dan SESSION_SECRET di file .env');
  process.exit(1);
}

// ---------- penyimpanan file ----------
const F_LOGS = path.join(__dirname, 'logs.json');
const F_USERS = path.join(__dirname, 'users.json');
const F_WIFI = path.join(__dirname, 'wifi.json');

function baca(file, def) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { return def; }
}
function simpan(file, data) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, file);
}

const normUid = u => String(u || '').toUpperCase().replace(/[^0-9A-F]/g, '');
const uidValid = u => /^[0-9A-F]{8,20}$/.test(u);

let logs = baca(F_LOGS, []);
if (!Array.isArray(logs)) logs = [];

function muatUsers() {
  const d = baca(F_USERS, []);
  let list;
  if (Array.isArray(d)) {
    list = d.map(k => ({ uid: normUid(k.uid || k.id), nama: String(k.nama || k.name || '') }));
  } else {
    list = Object.entries(d).map(([uid, v]) => ({
      uid: normUid(uid),
      nama: typeof v === 'string' ? v : String((v && (v.nama || v.name)) || '')
    }));
  }
  return list.filter(k => k.uid);
}
let users = muatUsers();
let wifiList = baca(F_WIFI, []);
if (!Array.isArray(wifiList)) wifiList = [];

function saveLogs() { simpan(F_LOGS, logs); }
function saveUsers() { simpan(F_USERS, users); }
function saveWifi() { simpan(F_WIFI, wifiList); }

// ---------- status perangkat ----------
const device = { ssid: '', rssi: 0, ip: '', rfid: 0, lastSeen: 0 };
const OFFLINE_MS = 15000;

const persen = rssi => Math.max(0, Math.min(100, 2 * (rssi + 100)));
const kualitas = p => (p >= 70 ? 'Bagus' : p >= 40 ? 'Sedang' : 'Lemah');
const tanggalHariIni = (d = new Date()) => d.toLocaleDateString('sv-SE');

// ---------- sesi login ----------
const sessions = new Map();
const SESSION_MS = 12 * 60 * 60 * 1000;
const gagal = new Map();
const MAX_GAGAL = 5;
const KUNCI_MS = 5 * 60 * 1000;

const sign = id => crypto.createHmac('sha256', SESSION_SECRET).update(id).digest('hex');
const sama = (a, b) => {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
};
function ambilCookie(req, nama) {
  const c = req.headers.cookie || '';
  for (const p of c.split(';')) {
    const i = p.indexOf('=');
    if (i > 0 && p.slice(0, i).trim() === nama) return decodeURIComponent(p.slice(i + 1).trim());
  }
  return '';
}
function sudahLogin(req) {
  const v = ambilCookie(req, 'sid');
  const [id, sig] = v.split('.');
  if (!id || !sig || !sama(sign(id), sig)) return false;
  const exp = sessions.get(id);
  if (!exp || exp < Date.now()) { sessions.delete(id); return false; }
  return true;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of sessions) if (v < now) sessions.delete(k);
  for (const [k, v] of gagal) if (v.sampai && v.sampai < now) gagal.delete(k);
}, 60000);

// ---------- app ----------
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '100kb' }));
app.use(express.urlencoded({ extended: false, limit: '100kb' }));

const mauJson = req => req.is('json') || (req.headers.accept || '').includes('application/json') || req.path.startsWith('/api/');

// ----- login / logout -----
app.get('/login', (req, res) => {
  if (sudahLogin(req)) return res.redirect('/');
  res.sendFile(path.join(__dirname, 'views', 'login.html'));
});

app.post('/login', (req, res) => {
  const ip = req.socket.remoteAddress;
  const g = gagal.get(ip) || { n: 0, sampai: 0 };
  const balas = (kode, pesan) =>
    req.is('json') ? res.status(kode).json({ ok: false, error: pesan }) : res.redirect('/login?error=1');

  if (g.sampai > Date.now()) {
    const menit = Math.ceil((g.sampai - Date.now()) / 60000);
    return balas(429, 'Terlalu banyak percobaan. Coba lagi ' + menit + ' menit lagi.');
  }
  const { username, password } = req.body || {};
  const ok = sama(username || '', ADMIN_USER) && sama(password || '', ADMIN_PASS);
  if (!ok) {
    g.n += 1;
    if (g.n >= MAX_GAGAL) { g.sampai = Date.now() + KUNCI_MS; g.n = 0; }
    gagal.set(ip, g);
    return balas(401, 'Username atau password salah');
  }
  gagal.delete(ip);
  const id = crypto.randomBytes(24).toString('hex');
  sessions.set(id, Date.now() + SESSION_MS);
  res.setHeader('Set-Cookie', 'sid=' + id + '.' + sign(id) + '; HttpOnly; SameSite=Lax; Path=/; Max-Age=' + SESSION_MS / 1000);
  if (req.is('json')) return res.json({ ok: true, redirect: '/' });
  res.redirect('/');
});

function keluar(req, res) {
  const [id] = ambilCookie(req, 'sid').split('.');
  if (id) sessions.delete(id);
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  if (req.method === 'POST' && mauJson(req)) return res.json({ ok: true });
  res.redirect('/login');
}
app.post('/logout', keluar);
app.get('/logout', keluar);

// ----- jalur ESP8266 (tanpa login) -----
app.all('/api/heartbeat', (req, res) => {
  const q = { ...req.query, ...(req.body || {}) };
  device.ssid = String(q.ssid || device.ssid || '').slice(0, 64);
  device.rssi = parseInt(q.rssi, 10) || 0;
  device.ip = String(q.ip || req.socket.remoteAddress || '').slice(0, 45);
  device.rfid = q.rfid === undefined ? device.rfid : (parseInt(q.rfid, 10) ? 1 : 0);
  device.lastSeen = Date.now();
  res.type('text').send('OK');
});

app.all('/api/scan', (req, res) => {
  const q = { ...req.query, ...(req.body || {}) };
  const uid = normUid(q.uid);
  if (!uidValid(uid)) return res.status(400).type('text').send('UID TIDAK VALID');
  device.lastSeen = Date.now();

  const user = users.find(u => u.uid === uid);
  const sekarang = new Date();
  const tgl = tanggalHariIni(sekarang);
  let status;
  if (!user) {
    status = 'TIDAK DIKENAL';
  } else {
    const terakhir = [...logs].reverse().find(l => l.uid === uid && l.tanggal === tgl && l.status !== 'TIDAK DIKENAL');
    status = terakhir && terakhir.status === 'MASUK' ? 'KELUAR' : 'MASUK';
  }
  logs.push({
    id: crypto.randomBytes(6).toString('hex'),
    uid,
    nama: user ? user.nama : '',
    status,
    dikenal: !!user,
    tanggal: tgl,
    jam: sekarang.toLocaleTimeString('id-ID', { hour12: false }),
    waktu: sekarang.toISOString()
  });
  if (logs.length > 5000) logs = logs.slice(-5000);
  saveLogs();
  if (user) res.setHeader('X-Nama', encodeURIComponent(user.nama));
  res.type('text').send(status);
});

// ----- jalur ESP8266 dengan DEVICE_KEY -----
function cekKunci(req, res, next) {
  const k = req.query.key || req.query.k || req.query.devkey || req.query.device_key || req.headers['x-device-key'] || '';
  if (!DEVICE_KEY || sama(k, DEVICE_KEY)) return next();
  res.status(403).json({ error: 'Kunci perangkat salah' });
}
app.get('/api/device/config', cekKunci, (req, res) => {
  res.json({
    users: users.map(u => ({ uid: u.uid, nama: u.nama })),
    wifi: wifiList.map(w => ({ ssid: w.ssid, password: w.password }))
  });
});
app.get('/api/device/nama', cekKunci, (req, res) => {
  const u = users.find(x => x.uid === normUid(req.query.uid));
  res.type('text').send(u ? u.nama : '');
});
app.get('/api/device/wifi', cekKunci, (req, res) => {
  res.json(wifiList.map(w => ({ ssid: w.ssid, password: w.password })));
});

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
app.get('/api/data', (req, res) => {
  const online = Date.now() - device.lastSeen < OFFLINE_MS && device.lastSeen > 0;
  const p = persen(device.rssi);
  const tgl = tanggalHariIni();
  const hariIni = logs.filter(l => l.tanggal === tgl);
  const terbaru = [...logs].reverse();
  res.json({
    device: {
      online,
      ssid: device.ssid,
      rssi: device.rssi,
      persen: p,
      kualitas: kualitas(p),
      ip: device.ip,
      rfid: device.rfid,
      lastSeen: device.lastSeen
    },
    hariIni: {
      total: hariIni.length,
      masuk: hariIni.filter(l => l.status === 'MASUK').length,
      keluar: hariIni.filter(l => l.status === 'KELUAR').length
    },
    terakhir: terbaru[0] || null,
    logs: terbaru.slice(0, 300),
    users: users,
    wifi: wifiList.map(w => ({ ssid: w.ssid, terhubung: online && w.ssid === device.ssid }))
  });
});

// ----- hapus riwayat -----
app.delete('/api/logs/:id', (req, res) => {
  const n = logs.length;
  logs = logs.filter(l => l.id !== req.params.id);
  saveLogs();
  res.json({ terhapus: n - logs.length });
});
// hapus semua riwayat milik satu UID (kartu tidak dikenal)
app.delete('/api/logs/uid/:uid', (req, res) => {
  const uid = normUid(req.params.uid);
  const n = logs.length;
  logs = logs.filter(l => l.uid !== uid);
  saveLogs();
  res.json({ terhapus: n - logs.length });
});
app.delete('/api/logs', (req, res) => {
  const n = logs.length;
  logs = [];
  saveLogs();
  res.json({ terhapus: n });
});

// ----- kartu terdaftar -----
app.get('/api/users', (req, res) => res.json(users));
app.get('/api/kartu-kelola', (req, res) => res.json(users));

app.post('/api/users', (req, res) => {
  const uid = normUid(req.body && req.body.uid);
  const nama = String((req.body && req.body.nama) || '').trim().slice(0, 40);
  if (!uidValid(uid)) return res.status(400).json({ error: 'UID harus 8-20 karakter (0-9, A-F)' });
  if (!nama) return res.status(400).json({ error: 'Nama wajib diisi' });
  const ada = users.find(u => u.uid === uid);
  if (ada) ada.nama = nama; else users.push({ uid, nama });
  logs.forEach(l => { if (l.uid === uid) { l.nama = nama; if (l.status === 'TIDAK DIKENAL') l.dikenal = true; } });
  saveUsers(); saveLogs();
  res.json({ ok: true });
});
app.put('/api/users/:uid', (req, res) => {
  const uid = normUid(req.params.uid);
  const nama = String((req.body && req.body.nama) || '').trim().slice(0, 40);
  const u = users.find(x => x.uid === uid);
  if (!u) return res.status(404).json({ error: 'Kartu tidak ditemukan' });
  if (!nama) return res.status(400).json({ error: 'Nama wajib diisi' });
  u.nama = nama;
  logs.forEach(l => { if (l.uid === uid) l.nama = nama; });
  saveUsers(); saveLogs();
  res.json({ ok: true });
});

// hapus satu kartu tersimpan
app.delete('/api/users/:uid', (req, res) => {
  const uid = normUid(req.params.uid);
  const n = users.length;
  users = users.filter(u => u.uid !== uid);
  saveUsers();
  res.json({ terhapus: n - users.length });
});

// hapus banyak kartu / semua kartu tersimpan
app.post('/api/kartu-hapus', (req, res) => {
  const n = users.length;
  if (req.body && req.body.semua === true) {
    users = [];
  } else if (req.body && Array.isArray(req.body.uids)) {
    const h = new Set(req.body.uids.map(normUid));
    users = users.filter(u => !h.has(u.uid));
  } else {
    return res.status(400).json({ error: 'Data tidak valid' });
  }
  saveUsers();
  res.json({ terhapus: n - users.length, sisa: users.length });
});

// ----- WiFi tersimpan (password tidak pernah dikirim ke browser) -----
app.get('/api/wifi', (req, res) => {
  const online = Date.now() - device.lastSeen < OFFLINE_MS && device.lastSeen > 0;
  res.json(wifiList.map(w => ({ ssid: w.ssid, terhubung: online && w.ssid === device.ssid })));
});
app.post('/api/wifi', (req, res) => {
  const ssid = String((req.body && (req.body.ssid || req.body.nama)) || '').trim().slice(0, 32);
  const password = String((req.body && req.body.password) || '').slice(0, 63);
  if (!ssid) return res.status(400).json({ error: 'Nama WiFi wajib diisi' });
  if (password && password.length < 8) return res.status(400).json({ error: 'Password minimal 8 karakter' });
  const ada = wifiList.find(w => w.ssid === ssid);
  if (ada) {
    ada.password = password;
  } else {
    if (wifiList.length >= 5) return res.status(400).json({ error: 'Maksimal 5 WiFi tersimpan' });
    wifiList.push({ ssid, password });
  }
  saveWifi();
  res.json({ ok: true });
});
app.delete('/api/wifi/:ssid', (req, res) => {
  const n = wifiList.length;
  wifiList = wifiList.filter(w => w.ssid !== req.params.ssid);
  saveWifi();
  res.json({ terhapus: n - wifiList.length });
});

// ----- halaman -----
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.use(express.static(path.join(__dirname, 'public'), { index: false }));

app.use((req, res) => res.status(404).send('Tidak ditemukan'));

// ----- jalankan -----
app.listen(PORT, '0.0.0.0', () => {
  console.log('Dashboard: http://localhost:' + PORT);
  Object.values(os.networkInterfaces()).flat()
    .filter(i => i && i.family === 'IPv4' && !i.internal)
    .forEach(i => console.log('IP untuk ESP8266 (SERVER_URL): http://' + i.address + ':' + PORT));
});
