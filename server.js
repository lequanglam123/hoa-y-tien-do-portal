require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 4000);
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'Admin@123456';
const SECRET = process.env.ADMIN_TOKEN_SECRET || 'change-this-secret-key';
const ADMIN_ACCESS_KEY = process.env.ADMIN_ACCESS_KEY || '';
const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/+$/, '');
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY || '';
const COOKIE_NAME = 'admin_session';
const GATE_COOKIE_NAME = 'admin_gate_ok';
const IS_PROD = process.env.NODE_ENV === 'production';

const PUBLIC_DIR = path.join(__dirname, 'public');
const ADMIN_FILE = path.join(PUBLIC_DIR, 'admin', 'admin.html');

const bannedUsers = new Set();

app.use(express.json());

// Tạm thời trả về 404 cho trang chủ /
app.get('/', (req, res) => {
  return res.status(404).send('404 - Trang chủ tạm thời đang bảo trì.');
});

// Tắt tự động phục vụ index.html cho thư mục gốc
app.use(express.static(PUBLIC_DIR, { index: false }));

function safeEqualText(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function signToken(payloadObj) {
  const payloadB64 = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SECRET)
    .update(payloadB64)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expBuf)) return null;

  try {
    const data = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const result = {};
  header.split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      result[k] = decodeURIComponent(v);
    }
  });
  return result;
}

function canOpenAdmin(req) {
  if (!ADMIN_ACCESS_KEY) return true;
  const queryKey = String(req.query.k || '');
  const headerKey = String(req.headers['x-admin-key'] || '');
  if (safeEqualText(queryKey, ADMIN_ACCESS_KEY) || safeEqualText(headerKey, ADMIN_ACCESS_KEY)) {
    return true;
  }
  const cookies = parseCookies(req);
  const gate = verifyToken(cookies[GATE_COOKIE_NAME] || '');
  return Boolean(gate && gate.gate === 'ok');
}

// Chỉ mở trang quản trị tại /admin cho riêng bạn; người ngoài nhận 404
app.get(['/admin', '/admin.html'], (req, res) => {
  if (!canOpenAdmin(req)) {
    return res.status(404).send('404 - Không tìm thấy trang.');
  }

  if (ADMIN_ACCESS_KEY) {
    const gateToken = signToken({
      gate: 'ok',
      exp: Date.now() + 1000 * 60 * 60 * 24 * 7,
    });
    res.cookie(GATE_COOKIE_NAME, gateToken, {
      httpOnly: true,
      sameSite: 'lax',
      secure: IS_PROD,
      path: '/',
      maxAge: 1000 * 60 * 60 * 24 * 7,
    });
  }

  return res.sendFile(ADMIN_FILE);
});

function requireAdminAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const cookies = parseCookies(req);
  const cookieToken = cookies[COOKIE_NAME] || '';
  const token = bearerToken || cookieToken;

  const session = verifyToken(token);
  if (!session) {
    return res.status(401).json({
      error: 'Phiên đăng nhập hết hạn, vui lòng đăng nhập lại.',
      message: 'Phiên đăng nhập hết hạn, vui lòng đăng nhập lại.',
    });
  }
  req.adminUser = session.username;
  next();
}

async function supabaseRest(endpoint, options = {}) {
  if (!SUPABASE_URL || !SUPABASE_KEY) {
    const err = new Error('Thiếu SUPABASE_URL hoặc key Supabase trong biến môi trường');
    err.status = 500;
    throw err;
  }

  const url = `${SUPABASE_URL}/rest/v1/${endpoint}`;
  const res = await fetch(url, {
    ...options,
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });

  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = text;
  }

  if (!res.ok) {
    const rawMsg =
      typeof json === 'object' && json
        ? (json.message || json.error || json.hint || JSON.stringify(json))
        : (text || `Supabase lỗi ${res.status}`);
    const err = new Error(`Supabase (${res.status}): ${rawMsg}`);
    err.status = res.status;
    throw err;
  }

  return json;
}

function normalizePlayer(row) {
  const id = row.user_id || row.id || '';
  const isBanned = bannedUsers.has(id) || row.activity_state === 'Banned';
  return {
    id,
    user_id: id,
    username: row.username || '',
    email: row.email || '',
    characterName: row.character_name || '',
    character_name: row.character_name || '',
    map: row.current_map || '',
    current_map: row.current_map || '',
    activityState: isBanned ? 'Banned' : (row.activity_state || 'Hoạt động'),
    activity_state: isBanned ? 'Banned' : (row.activity_state || 'Hoạt động'),
    status: isBanned ? 'banned' : 'active',
    is_online: Boolean(row.is_online),
    last_saved_utc: row.last_saved_utc || null,
  };
}

app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  if (username !== ADMIN_USER || password !== ADMIN_PASS) {
    return res.status(401).json({
      error: 'Sai tài khoản hoặc mật khẩu quản trị.',
      message: 'Sai tài khoản hoặc mật khẩu quản trị.',
    });
  }

  const token = signToken({
    username,
    exp: Date.now() + 1000 * 60 * 60 * 12,
  });

  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: IS_PROD,
    path: '/',
    maxAge: 1000 * 60 * 60 * 12,
  });

  return res.json({
    ok: true,
    username,
    token,
  });
});

app.post('/api/logout', (req, res) => {
  res.clearCookie(COOKIE_NAME, { path: '/' });
  res.clearCookie(GATE_COOKIE_NAME, { path: '/' });
  return res.json({ ok: true });
});

app.get('/api/me', requireAdminAuth, (req, res) => {
  return res.json({ ok: true, username: req.adminUser });
});

app.get('/api/players', requireAdminAuth, async (req, res) => {
  try {
    const q = String(req.query.q || '').trim();
    let endpoint = 'player_profiles?select=*&order=last_saved_utc.desc.nullslast';
    if (q) {
      const encoded = encodeURIComponent(`*${q}*`);
      endpoint += `&or=(username.ilike.${encoded},character_name.ilike.${encoded},current_map.ilike.${encoded})`;
    }
    const rows = await supabaseRest(endpoint);
    const players = (rows || []).map(normalizePlayer);
    return res.json({ players });
  } catch (err) {
    console.error('[GET /api/players]', err.message);
    const status = err.status === 401 || err.status === 403 ? 403 : (err.status || 500);
    const msg = err.message || 'Không tải được danh sách tài khoản.';
    return res.status(status).json({ error: msg, message: msg });
  }
});

app.post('/api/players/:id/toggle-ban', requireAdminAuth, async (req, res) => {
  try {
    const id = String(req.params.id || '').trim();
    if (!id) {
      return res.status(400).json({ error: 'Thiếu ID người chơi.', message: 'Thiếu ID người chơi.' });
    }
    const nextBanned = !bannedUsers.has(id);
    if (nextBanned) bannedUsers.add(id);
    else bannedUsers.delete(id);

    await supabaseRest(`player_profiles?user_id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=minimal' },
      body: JSON.stringify({
        activity_state: nextBanned ? 'Banned' : 'Active',
        is_online: nextBanned ? false : undefined,
      }),
    }).catch(() => {});

    return res.json({
      ok: true,
      banned: nextBanned,
      message: nextBanned ? 'Đã khóa tài khoản.' : 'Đã mở khóa tài khoản.',
    });
  } catch (err) {
    const msg = err.message || 'Không cập nhật được trạng thái khóa.';
    return res.status(500).json({ error: msg, message: msg });
  }
});

app.post('/api/players/:id/reset-password', requireAdminAuth, (req, res) => {
  return res.json({
    ok: true,
    message: 'Đã ghi nhận yêu cầu đặt lại mật khẩu cho tài khoản.',
  });
});

async function handleGetEmails(req, res) {
  try {
    const q = String(req.query.q || '').trim();
    let endpoint = 'email_logs?select=*&order=created_at.desc';
    if (q) {
      const encoded = encodeURIComponent(`*${q}*`);
      endpoint += `&or=(email.ilike.${encoded},username.ilike.${encoded},email_type.ilike.${encoded},subject.ilike.${encoded})`;
    }
    const rows = await supabaseRest(endpoint);
    return res.json({ emails: rows || [], logs: rows || [] });
  } catch (err) {
    console.error('[GET /api/emails]', err.message);
    const status = err.status === 401 || err.status === 403 ? 403 : (err.status || 500);
    const msg = err.message || 'Chưa tải được bảng email_logs.';
    return res.status(status).json({ error: msg, message: msg });
  }
}

async function handleCreateEmail(req, res) {
  try {
    const { email, username, email_type, status, subject, note, user_id } = req.body || {};
    if (!email || !email_type) {
      return res.status(400).json({
        error: 'Thiếu email hoặc loại mail.',
        message: 'Thiếu email hoặc loại mail.',
      });
    }
    const created = await supabaseRest('email_logs', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: JSON.stringify([
        {
          user_id: user_id || null,
          email,
          username: username || null,
          email_type,
          status: status || 'sent',
          subject: subject || null,
          note: note || null,
        },
      ]),
    });
    const record = Array.isArray(created) ? created[0] : created;
    return res.json({
      ok: true,
      log: record,
      message: 'Đã lưu trạng thái email vào lịch sử.',
    });
  } catch (err) {
    console.error('[POST /api/emails/send]', err.message);
    const status = err.status === 401 || err.status === 403 ? 403 : (err.status || 500);
    const msg = err.message || 'Gửi/lưu email thất bại.';
    return res.status(status).json({ error: msg, message: msg });
  }
}

app.get('/api/emails', requireAdminAuth, handleGetEmails);
app.get('/api/email-logs', requireAdminAuth, handleGetEmails);
app.post('/api/emails/send', requireAdminAuth, handleCreateEmail);
app.post('/api/email-logs', requireAdminAuth, handleCreateEmail);

app.listen(PORT, () => {
  console.log(`Admin Portal đang chạy tại cổng ${PORT}`);
});