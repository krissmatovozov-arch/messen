const http = require('http');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const { rateLimit } = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const { DatabaseSync } = require('node:sqlite'); // встроенная в Node.js, ничего компилировать не нужно

// Хеширование паролей: scrypt из встроенного crypto (без внешних библиотек)
const scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 64, (e, k) => (e ? rej(e) : res(k))));
async function hash(pw) {
  const salt = crypto.randomBytes(16);
  return `scrypt$${salt.toString('hex')}$${(await scrypt(pw, salt)).toString('hex')}`;
}
async function verify(stored, pw) {
  const [, salt, key] = String(stored).split('$');
  const k = await scrypt(pw, Buffer.from(salt, 'hex'));
  const exp = Buffer.from(key, 'hex');
  return k.length === exp.length && crypto.timingSafeEqual(k, exp);
}
const { WebSocketServer } = require('ws');

const PORT = process.env.PORT || 3000;
// Секрет для токенов: из env, иначе генерируется один раз и сохраняется в файл (чтобы логины не слетали при перезапуске)
const fs = require('fs');
const SECRET_FILE = path.join(__dirname, '.jwt_secret');
const JWT_SECRET = process.env.JWT_SECRET || (() => {
  try { return fs.readFileSync(SECRET_FILE, 'utf8').trim(); } catch {}
  const s = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SECRET_FILE, s, { mode: 0o600 });
  return s;
})();
const NICK_RE = /^[a-zA-Z0-9_]{3,20}$/;

// ---------- БД ----------
const db = new DatabaseSync(process.env.DB_PATH || 'messenger.db');
db.exec('PRAGMA journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  nick TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pass_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  code_hash TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY,
  from_id INTEGER NOT NULL REFERENCES users(id),
  to_id INTEGER NOT NULL REFERENCES users(id),
  text TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(from_id, to_id, id);
`);

const q = {
  userByNick: db.prepare('SELECT * FROM users WHERE nick = ?'),
  userById: db.prepare('SELECT id, nick FROM users WHERE id = ?'),
  insertUser: db.prepare('INSERT INTO users (nick, pass_hash, created_at) VALUES (?, ?, ?)'),
  insertCode: db.prepare('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)'),
  codes: db.prepare('SELECT * FROM recovery_codes WHERE user_id = ? AND used = 0'),
  useCode: db.prepare('UPDATE recovery_codes SET used = 1 WHERE id = ?'),
  setPass: db.prepare('UPDATE users SET pass_hash = ? WHERE id = ?'),
  search: db.prepare("SELECT nick FROM users WHERE nick LIKE ? ESCAPE '\\' LIMIT 20"),
  insertMsg: db.prepare('INSERT INTO messages (from_id, to_id, text, created_at) VALUES (?, ?, ?, ?)'),
  history: db.prepare(`
    SELECT m.id, u.nick AS "from", m.text, m.created_at AS ts FROM messages m
    JOIN users u ON u.id = m.from_id
    WHERE (m.from_id = ? AND m.to_id = ?) OR (m.from_id = ? AND m.to_id = ?)
    ORDER BY m.id DESC LIMIT 100`),
  dialogs: db.prepare(`
    SELECT u.nick AS nick, m.text AS last, m.created_at AS ts, (m.from_id = ?) AS mine
    FROM messages m JOIN users u ON u.id = CASE WHEN m.from_id = ? THEN m.to_id ELSE m.from_id END
    WHERE m.id IN (
      SELECT MAX(id) FROM messages WHERE from_id = ? OR to_id = ?
      GROUP BY CASE WHEN from_id = ? THEN to_id ELSE from_id END)
    ORDER BY m.id DESC`),
};

// ---------- хелперы ----------
const makeToken = (u) => jwt.sign({ id: u.id, nick: u.nick }, JWT_SECRET, { expiresIn: '30d' });

function genRecoveryCodes(n = 8) {
  return Array.from({ length: n }, () => {
    const raw = crypto.randomBytes(5).toString('hex').toUpperCase(); // 10 символов
    return `${raw.slice(0, 5)}-${raw.slice(5)}`;
  });
}

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  try {
    req.user = jwt.verify(h.replace('Bearer ', ''), JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Не авторизован' });
  }
}

const validCreds = (nick, password) =>
  typeof nick === 'string' && NICK_RE.test(nick) && typeof password === 'string' && password.length >= 8 && password.length <= 128;

// ---------- HTTP ----------
const app = express();
app.use(cors()); // авторизация по заголовку Bearer (без cookie), так что открытый CORS безопасен — нужен для APK
app.use(express.json({ limit: '10kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });

app.post('/api/register', authLimiter, async (req, res) => {
  const { nick, password } = req.body || {};
  if (!validCreds(nick, password))
    return res.status(400).json({ error: 'Ник: 3–20 символов (латиница, цифры, _). Пароль: от 8 символов.' });
  if (q.userByNick.get(nick)) return res.status(409).json({ error: 'Ник уже занят' });

  const passHash = await hash(password);
  const codes = genRecoveryCodes();
  const codeHashes = await Promise.all(codes.map((c) => hash(c)));

  let id;
  try {
    db.exec('BEGIN');
    id = Number(q.insertUser.run(nick, passHash, Date.now()).lastInsertRowid);
    codeHashes.forEach((h) => q.insertCode.run(id, h));
    db.exec('COMMIT');
  } catch {
    try { db.exec('ROLLBACK'); } catch {}
    return res.status(409).json({ error: 'Ник уже занят' });
  }

  // recovery-коды показываются ТОЛЬКО сейчас
  res.json({ token: makeToken({ id, nick }), nick, recoveryCodes: codes });
});

app.post('/api/login', authLimiter, async (req, res) => {
  const { nick, password } = req.body || {};
  const u = typeof nick === 'string' ? q.userByNick.get(nick) : null;
  const ok = u && typeof password === 'string' && (await verify(u.pass_hash, password).catch(() => false));
  if (!ok) return res.status(401).json({ error: 'Неверный ник или пароль' });
  res.json({ token: makeToken(u), nick: u.nick });
});

app.post('/api/recover', authLimiter, async (req, res) => {
  const { nick, code, newPassword } = req.body || {};
  if (typeof newPassword !== 'string' || newPassword.length < 8 || newPassword.length > 128 || typeof code !== 'string')
    return res.status(400).json({ error: 'Неверные данные' });
  const u = typeof nick === 'string' ? q.userByNick.get(nick) : null;
  if (u) {
    for (const row of q.codes.all(u.id)) {
      if (await verify(row.code_hash, code.trim().toUpperCase()).catch(() => false)) {
        q.useCode.run(row.id);
        q.setPass.run(await hash(newPassword), u.id);
        return res.json({ ok: true });
      }
    }
  }
  res.status(401).json({ error: 'Неверный ник или код' });
});

app.get('/api/users/search', auth, (req, res) => {
  const s = String(req.query.q || '').replace(/[\\%_]/g, '\\$&');
  res.json(q.search.all(s + '%').map((r) => r.nick).filter((n) => n !== req.user.nick));
});

app.get('/api/dialogs', auth, (req, res) => {
  const id = req.user.id;
  res.json(q.dialogs.all(id, id, id, id, id).map((r) => ({ nick: r.nick, last: r.last, ts: r.ts, mine: !!r.mine })));
});

app.get('/api/messages/:nick', auth, (req, res) => {
  const other = q.userByNick.get(req.params.nick);
  if (!other) return res.status(404).json({ error: 'Пользователь не найден' });
  res.json(q.history.all(req.user.id, other.id, other.id, req.user.id).reverse());
});

// ---------- WebSocket ----------
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 64 * 1024 });
const online = new Map(); // userId -> Set<ws>
const SIGNALS = new Set(['invite', 'accept', 'reject', 'end', 'busy', 'desc', 'ice']);

wss.on('connection', (ws, req) => {
  let user;
  try {
    const token = new URL(req.url, 'http://x').searchParams.get('token');
    user = jwt.verify(token, JWT_SECRET);
  } catch {
    return ws.close(4001, 'unauthorized');
  }
  if (!online.has(user.id)) online.set(user.id, new Set());
  online.get(user.id).add(ws);

  let sent = 0, sigCount = 0; // анти-флуд: 20 сообщений и 400 сигналов звонков / 10 сек
  const timer = setInterval(() => { sent = 0; sigCount = 0; }, 10_000);

  ws.on('message', (raw) => {
    let m;
    try { m = JSON.parse(raw); } catch { return; }
    if (!m || typeof m !== 'object') return;

    // --- сигналинг звонков (WebRTC): сервер только пересылает, видео/звук идут напрямую между людьми ---
    if (m.type === 'signal') {
      if (++sigCount > 400) return;
      const d = m.data;
      const to = typeof m.to === 'string' ? q.userByNick.get(m.to) : null;
      if (!to || to.id === user.id || !d || typeof d.t !== 'string' || !SIGNALS.has(d.t)) return;
      const targets = online.get(to.id);
      if (!targets || !targets.size) {
        if (d.t === 'invite') ws.send(JSON.stringify({ type: 'signal', from: to.nick, data: { t: 'unavailable' } }));
        return;
      }
      const payload = JSON.stringify({ type: 'signal', from: user.nick, data: d });
      targets.forEach((c) => c.readyState === 1 && c.send(payload));
      // ответили с одного устройства — остальные мои вкладки перестают звонить
      if (d.t === 'accept' || d.t === 'reject')
        online.get(user.id).forEach((c) => c !== ws && c.readyState === 1 && c.send(JSON.stringify({ type: 'signal', from: to.nick, data: { t: 'taken' } })));
      return;
    }

    if (++sent > 20) return;
    const text = typeof m.text === 'string' ? m.text.trim().slice(0, 2000) : '';
    const to = typeof m.to === 'string' ? q.userByNick.get(m.to) : null;
    if (!text || !to) return;

    const ts = Date.now();
    q.insertMsg.run(user.id, to.id, text, ts);
    const payload = JSON.stringify({ type: 'message', from: user.nick, to: to.nick, text, ts });
    for (const id of new Set([user.id, to.id]))
      online.get(id)?.forEach((c) => c.readyState === 1 && c.send(payload));
  });

  ws.on('close', () => {
    clearInterval(timer);
    const set = online.get(user.id);
    set?.delete(ws);
    if (set && !set.size) online.delete(user.id);
  });
});

server.listen(PORT, () => console.log(`Messenger on http://localhost:${PORT}`));
module.exports = server;
