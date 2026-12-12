require("dotenv").config();
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cookieParser = require("cookie-parser");
const nodemailer = require("nodemailer");
const { createClient } = require("@supabase/supabase-js");

const app = express();
const PORT = process.env.PORT || 3000;

// --- Biến môi trường ---
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

const ADMIN_ACCESS_KEY = (process.env.ADMIN_ACCESS_KEY || "").trim();
const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASS = process.env.ADMIN_PASS || "";
const ADMIN_TOKEN_SECRET = process.env.ADMIN_TOKEN_SECRET || "change-this-secret";

const APP_BASE_URL = (process.env.APP_BASE_URL || "https://hoaytiendo.io.vn").replace(/\/+$/, "");

// Cấu hình SMTP iNET (mail.hoaytiendo.io.vn)
const SMTP_HOST = process.env.SMTP_HOST || "mail.hoaytiendo.io.vn";
const SMTP_PORT = Number(process.env.SMTP_PORT || 465);
const SMTP_SECURE =
  process.env.SMTP_SECURE !== undefined
    ? String(process.env.SMTP_SECURE).toLowerCase() === "true"
    : SMTP_PORT === 465;
const SMTP_USER = process.env.SMTP_USER || "";
const SMTP_PASS = process.env.SMTP_PASS || "";
const SMTP_FROM =
  process.env.SMTP_FROM || `"Họa Ý Tiên Đồ" <${SMTP_USER || "noreply@hoaytiendo.io.vn"}>`;

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
  console.warn("Thiếu SUPABASE_URL hoặc SUPABASE_SERVICE_ROLE_KEY trong biến môi trường.");
}

const supabaseAdmin = createClient(SUPABASE_URL || "", SUPABASE_SERVICE_ROLE_KEY || "", {
  auth: { autoRefreshToken: false, persistSession: false },
});

app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// --- Helper xác thực Admin ---
function signSessionToken(username) {
  const payload = Buffer.from(
    JSON.stringify({ u: username, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 })
  ).toString("base64url");
  const sig = crypto
    .createHmac("sha256", ADMIN_TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  return `${payload}.${sig}`;
}

function verifySessionToken(token) {
  if (!token || !token.includes(".")) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;
  const expected = crypto
    .createHmac("sha256", ADMIN_TOKEN_SECRET)
    .update(payload)
    .digest("base64url");
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function extractAccessKey(req) {
  return String(
    req.query?.k || req.headers["x-admin-key"] || req.cookies?.admin_key || ""
  ).trim();
}

function hasValidAccessKey(req) {
  if (!ADMIN_ACCESS_KEY) return true;
  const key = extractAccessKey(req);
  return key.length > 0 && key === ADMIN_ACCESS_KEY;
}

function requireAdminAuth(req, res, next) {
  const authHeader = req.headers.authorization || "";
  const bearer = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  const token = req.cookies?.admin_session || bearer;
  const session = verifySessionToken(token);
  if (!session) {
    return res.status(401).json({ ok: false, message: "Chưa đăng nhập phiên quản trị." });
  }
  req.admin = session;
  next();
}

function handleAdminLogin(req, res) {
  if (!hasValidAccessKey(req)) {
    return res.status(403).json({ ok: false, message: "Khóa truy cập không hợp lệ." });
  }
  const { username, password } = req.body || {};
  if (!ADMIN_PASS || username !== ADMIN_USER || password !== ADMIN_PASS) {
    return res.status(401).json({ ok: false, message: "Sai tài khoản hoặc mật khẩu quản trị." });
  }
  const token = signSessionToken(username);
  res.cookie("admin_session", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
  return res.json({ ok: true, token });
}

// --- Helper gửi Mail qua SMTP iNET ---
function createMailTransport() {
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
    return null;
  }
  return nodemailer.createTransport({
    host: SMTP_HOST,
    port: SMTP_PORT,
    secure: SMTP_SECURE,
    auth: {
      user: SMTP_USER,
      pass: SMTP_PASS,
    },
    tls: {
      rejectUnauthorized: false,
    },
  });
}

function escapeHtml(str = "") {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildEmailHtml({ mailType, subject, bodyText, imageUrl, username, resetUrl }) {
  const greetingName = username ? `Huynh/Tỷ <strong>${escapeHtml(username)}</strong>` : "Huynh/Tỷ";
  const safeBody = escapeHtml(bodyText || "").replace(/\r?\n/g, "<br/>");
  const safeImageUrl =
    imageUrl && /^https?:\/\/[^\s"'<>]+$/i.test(imageUrl.trim()) ? imageUrl.trim() : "";

  const typeLabelMap = {
    activation: "Kích hoạt tài khoản",
    recovery: "Khôi phục mật khẩu",
    event: "Sự kiện Họa Ý Tiên Đồ",
    personal: "Thông báo riêng",
    notice: "Thông báo hệ thống",
    error_alert: "Thông báo lỗi hệ thống",
  };
  const badgeText = typeLabelMap[mailType] || "Thông báo Họa Ý Tiên Đồ";

  const resetBlock = resetUrl
    ? `<p style="margin:18px 0;">
         <a href="${escapeHtml(resetUrl)}" style="display:inline-block;padding:10px 18px;background:#1d6fe8;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:600;">
           Đặt lại mật khẩu ngay
         </a>
       </p>
       <p style="font-size:12px;color:#64748b;">Hoặc mở liên kết: ${escapeHtml(resetUrl)}</p>`
    : "";

  const imageBlock = safeImageUrl
    ? `<div style="margin:16px 0;text-align:center;">
         <img src="${escapeHtml(safeImageUrl)}" alt="Họa Ý Tiên Đồ" style="max-width:100%;height:auto;border-radius:10px;display:inline-block;" />
       </div>`
    : "";

  const defaultClosing =
    mailType === "activation"
      ? "Chúc huynh/tỷ hành tẩu thuận lợi, sớm bước lên tiên lộ cùng <strong>Họa Ý Tiên Đồ</strong>. Cảm ơn huynh/tỷ đã tin tưởng đồng hành!"
      : "Cảm ơn huynh/tỷ đã luôn đồng hành và ủng hộ <strong>Họa Ý Tiên Đồ</strong>!";

  return `
  <div style="font-family:'Be Vietnam Pro',Arial,sans-serif;max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
    <div style="background:#0f172a;color:#ffffff;padding:16px 22px;">
      <div style="font-size:18px;font-weight:700;">Họa Ý Tiên Đồ</div>
      <div style="font-size:12px;color:#cbd5e1;margin-top:2px;">${escapeHtml(badgeText)}</div>
    </div>
    <div style="padding:22px;color:#1e293b;font-size:14px;line-height:1.65;">
      <p>Kính gửi ${greetingName},</p>
      <p style="font-weight:600;color:#0f172a;">${escapeHtml(subject || badgeText)}</p>
      ${safeBody ? `<p>${safeBody}</p>` : ""}
      ${resetBlock}
      ${imageBlock}
      <p style="margin-top:18px;">${defaultClosing}</p>
    </div>
  </div>`;
}

async function insertEmailLogSafe(payload) {
  const { error } = await supabaseAdmin.from("email_logs").insert(payload);
  if (error && error.message && error.message.includes("mail_type")) {
    const fallbackPayload = { ...payload };
    fallbackPayload.email_type = fallbackPayload.mail_type || "notice";
    delete fallbackPayload.mail_type;
    const { error: retryErr } = await supabaseAdmin.from("email_logs").insert(fallbackPayload);
    if (retryErr) {
      console.error("Lỗi ghi email_logs:", retryErr.message);
    }
    return;
  }
  if (error) {
    console.error("Lỗi ghi email_logs:", error.message);
  }
}

async function sendSingleEmail({ to, username, mailType, subject, bodyText, imageUrl, resetUrl }) {
  const html = buildEmailHtml({ mailType, subject, bodyText, imageUrl, username, resetUrl });
  const textFallback = `${subject || mailType}\n\n${bodyText || ""}${resetUrl ? `\nLink: ${resetUrl}` : ""}`;
  const finalSubject = subject || `[Họa Ý Tiên Đồ] ${mailType}`;

  const transport = createMailTransport();
  let status = "sent";
  let note = bodyText || "";

  if (!transport) {
    status = "failed";
    note = "Chưa cấu hình SMTP_USER / SMTP_PASS trên server";
  } else {
    try {
      await transport.sendMail({
        from: SMTP_FROM,
        to,
        subject: finalSubject,
        text: textFallback,
        html,
      });
      status = "sent";
    } catch (err) {
      status = "failed";
      note = `SMTP lỗi: ${err.message}`;
    }
  }

  await insertEmailLogSafe({
    username: username || null,
    email: to,
    mail_type: mailType || "notice",
    subject: finalSubject,
    note,
    status,
  });

  return { to, username: username || "", status, error: status === "failed" ? note : null };
}

async function queryPlayersFiltered(q = "") {
  const term = String(q || "").trim().toLowerCase();
  const { data, error } = await supabaseAdmin
    .from("player_profiles")
    .select("*")
    .order("username", { ascending: true });

  if (error) {
    throw new Error(error.message);
  }

  return (data || []).filter((p) => {
    if (!term) return true;
    return (
      String(p.username || "").toLowerCase().includes(term) ||
      String(p.character_name || "").toLowerCase().includes(term) ||
      String(p.email || "").toLowerCase().includes(term)
    );
  });
}

async function queryEmailLogsFiltered(q = "") {
  const term = String(q || "").trim().toLowerCase();
  const { data, error } = await supabaseAdmin
    .from("email_logs")
    .select("*")
    .order("created_at", { ascending: false })
    .limit(200);

  if (error) {
    throw new Error(error.message);
  }

  return (data || []).filter((row) => {
    if (!term) return true;
    const typeVal = row.mail_type || row.email_type || "";
    return (
      String(row.email || "").toLowerCase().includes(term) ||
      String(row.username || "").toLowerCase().includes(term) ||
      String(typeVal).toLowerCase().includes(term) ||
      String(row.subject || "").toLowerCase().includes(term)
    );
  });
}

// --- Route /admin đặt trước static để kiểm soát access key rõ ràng ---
app.get(/^\/admin\/?$/, (req, res) => {
  if (!hasValidAccessKey(req)) {
    return res.status(403).send("Truy cập bị từ chối.");
  }
  if (req.query?.k) {
    res.cookie("admin_key", String(req.query.k).trim(), {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
  }
  return res.sendFile(path.join(__dirname, "public", "admin", "admin.html"));
});

// Phục vụ file tĩnh (public, public/admin, assets, fonts)
app.use(express.static(path.join(__dirname, "public")));
app.use("/admin", express.static(path.join(__dirname, "public", "admin")));
app.use("/assets", express.static(path.join(__dirname, "assets")));
app.use("/fonts", express.static(path.join(__dirname, "public", "fonts")));
app.use("/fonts", express.static(path.join(__dirname, "public", "admin", "fonts")));
app.use("/fonts", express.static(path.join(__dirname, "public", "admin", "assets", "fonts")));
app.use("/fonts", express.static(path.join(__dirname, "assets", "fonts")));

// --- Routes giao diện ---
app.get("/", (req, res) => {
  const rawUrl = String(req.originalUrl || "");
  const isRecoveryRedirect =
    rawUrl.includes("access_token=") || rawUrl.includes("type=recovery");

  const resetPath = path.join(__dirname, "public", "reset-password.html");
  if (isRecoveryRedirect && fs.existsSync(resetPath)) {
    return res.sendFile(resetPath);
  }

  const indexPath = path.join(__dirname, "public", "index.html");
  if (fs.existsSync(indexPath)) {
    return res.sendFile(indexPath);
  }
  return res.status(404).send("Not Found");
});

app.get(["/reset-password", "/reset-password.html"], (req, res) => {
  res.sendFile(path.join(__dirname, "public", "reset-password.html"));
});

// --- API xác thực Admin ---
app.post("/api/admin/login", handleAdminLogin);
app.post("/api/login", handleAdminLogin);

app.post("/api/admin/logout", (req, res) => {
  res.clearCookie("admin_session");
  return res.json({ ok: true });
});

// --- API quản lý người chơi ---
app.get("/api/admin/players", requireAdminAuth, async (req, res) => {
  try {
    const players = await queryPlayersFiltered(req.query.q);
    return res.json({ ok: true, players });
  } catch (err) {
    return res.status(500).json({ ok: false, message: err.message });
  }
});

app.get("/api/players", requireAdminAuth, async (req, res) => {
  try {
    const players = await queryPlayersFiltered(req.query.q);
    return res.json({ ok: true, players });
  } catch (err) {
    return res.status(500).json({ ok: false, message: err.message });
  }
});

app.get("/players", requireAdminAuth, async (req, res) => {
  try {
    const players = await queryPlayersFiltered(req.query.q);
    return res.json({ ok: true, players });
  } catch (err) {
    return res.status(500).json({ ok: false, message: err.message });
  }
});

app.post("/api/admin/players/toggle-lock", requireAdminAuth, async (req, res) => {
  const { username, is_locked } = req.body || {};
  if (!username) {
    return res.status(400).json({ ok: false, message: "Thiếu tên tài khoản." });
  }
  const { data, error } = await supabaseAdmin
    .from("player_profiles")
    .update({ is_locked: Boolean(is_locked) })
    .eq("username", username)
    .select()
    .single();

  if (error) {
    return res.status(500).json({ ok: false, message: error.message });
  }
  return res.json({ ok: true, player: data });
});

// Tạo link đặt lại mật khẩu và gửi qua email
app.post("/api/admin/players/reset-password", requireAdminAuth, async (req, res) => {
  const { username, email, user_id } = req.body || {};
  if (!email) {
    return res.status(400).json({ ok: false, message: "Tài khoản này chưa có email để gửi link đặt lại mật khẩu." });
  }

  const token = crypto.randomBytes(24).toString("hex");
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  const { error: tokErr } = await supabaseAdmin.from("password_reset_tokens").insert({
    token,
    user_id: user_id || null,
    username: username || null,
    expires_at: expiresAt,
    used: false,
  });

  if (tokErr) {
    return res.status(500).json({ ok: false, message: `Lỗi tạo mã đặt lại mật khẩu: ${tokErr.message}` });
  }

  const resetUrl = `${APP_BASE_URL}/reset-password?token=${encodeURIComponent(token)}${
    username ? `&user=${encodeURIComponent(username)}` : ""
  }`;

  const result = await sendSingleEmail({
    to: email,
    username,
    mailType: "recovery",
    subject: "Khôi phục mật khẩu tài khoản Họa Ý Tiên Đồ",
    bodyText:
      "Hệ thống nhận được yêu cầu đặt lại mật khẩu cho tài khoản của huynh/tỷ. Liên kết có hiệu lực trong 24 giờ.",
    resetUrl,
  });

  return res.json({
    ok: result.status === "sent",
    resetUrl,
    result,
    message:
      result.status === "sent"
        ? "Đã gửi email đặt lại mật khẩu thành công."
        : result.error || "Gửi email thất bại.",
  });
});

// API kiểm tra trùng tên tài khoản / tên nhân vật / email
app.post("/api/auth/check-availability", async (req, res) => {
  try {
    const username = String(req.body?.username || "").trim();
    const characterName = String(req.body?.character_name || "").trim();
    const email = String(req.body?.email || "").trim().toLowerCase();

    const { data: players, error: pErr } = await supabaseAdmin
      .from("player_profiles")
      .select("user_id, username, character_name");

    if (pErr) {
      return res.status(500).json({ ok: false, message: pErr.message });
    }

    const list = players || [];
    const usernameTaken =
      Boolean(username) &&
      list.some((p) => String(p.username || "").trim().toLowerCase() === username.toLowerCase());

    const characterTaken =
      Boolean(characterName) &&
      list.some(
        (p) => String(p.character_name || "").trim().toLowerCase() === characterName.toLowerCase()
      );

    let emailTaken = false;

    if (email) {
      let page = 1;
      const perPage = 200;
      while (true) {
        const { data: authData, error: authErr } = await supabaseAdmin.auth.admin.listUsers({
          page,
          perPage,
        });
        if (authErr) break;
        const users = authData?.users || [];
        if (users.some((u) => String(u.email || "").trim().toLowerCase() === email)) {
          emailTaken = true;
          break;
        }
        if (users.length < perPage) break;
        page += 1;
      }
    }

    return res.json({
      ok: true,
      usernameTaken,
      characterTaken,
      emailTaken,
    });
  } catch (err) {
    console.error("Check availability error:", err);
    return res.status(500).json({ ok: false, message: "Lỗi máy chủ khi kiểm tra dữ liệu." });
  }
});

// API công khai cho nút "Quên mật khẩu" từ client/game
app.post("/api/auth/forgot-password", async (req, res) => {
  try {
    const identifier = String(req.body?.identifier || req.body?.username || req.body?.email || "").trim();
    if (!identifier) {
      return res.status(400).json({ ok: false, message: "Vui lòng nhập tên tài khoản hoặc email." });
    }

    const { data: players, error: pErr } = await supabaseAdmin
      .from("player_profiles")
      .select("*");

    if (pErr) {
      return res.status(500).json({ ok: false, message: pErr.message });
    }

    const lowerId = identifier.toLowerCase();
    const matched = (players || []).find(
      (p) =>
        String(p.username || "").trim().toLowerCase() === lowerId ||
        String(p.email || "").trim().toLowerCase() === lowerId
    );

    if (!matched || !matched.email) {
      return res.status(404).json({
        ok: false,
        message: "Không tìm thấy tài khoản có email hợp lệ để gửi khôi phục.",
      });
    }

    const token = crypto.randomBytes(24).toString("hex");
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

    const { error: tokErr } = await supabaseAdmin.from("password_reset_tokens").insert({
      token,
      user_id: matched.user_id || null,
      username: matched.username || null,
      expires_at: expiresAt,
      used: false,
    });

    if (tokErr) {
      return res.status(500).json({ ok: false, message: `Lỗi tạo mã khôi phục: ${tokErr.message}` });
    }

    const resetUrl = `${APP_BASE_URL}/reset-password?token=${encodeURIComponent(token)}${
      matched.username ? `&user=${encodeURIComponent(matched.username)}` : ""
    }`;

    const result = await sendSingleEmail({
      to: matched.email,
      username: matched.username || "",
      mailType: "recovery",
      subject: "Khôi phục mật khẩu tài khoản Họa Ý Tiên Đồ",
      bodyText:
        "Hệ thống nhận được yêu cầu đặt lại mật khẩu. Liên kết có hiệu lực trong 24 giờ.",
      resetUrl,
    });

    return res.json({
      ok: result.status === "sent",
      message:
        result.status === "sent"
          ? "Đã gửi link đặt lại mật khẩu về email của tài khoản."
          : result.error || "Không gửi được email.",
    });
  } catch (err) {
    console.error("Forgot password error:", err);
    return res.status(500).json({ ok: false, message: "Lỗi máy chủ khi xử lý quên mật khẩu." });
  }
});

// API đổi mật khẩu thật từ trang /reset-password
app.post("/api/auth/reset-password", async (req, res) => {
  try {
    const { token, newPassword } = req.body || {};
    if (!token || typeof token !== "string") {
      return res.status(400).json({ ok: false, message: "Thiếu mã xác thực đặt lại mật khẩu." });
    }
    if (!newPassword || typeof newPassword !== "string" || newPassword.length < 6) {
      return res.status(400).json({ ok: false, message: "Mật khẩu mới cần có ít nhất 6 ký tự." });
    }

    const { data: tokenRow, error: tokenErr } = await supabaseAdmin
      .from("password_reset_tokens")
      .select("*")
      .eq("token", token)
      .eq("used", false)
      .single();

    if (tokenErr || !tokenRow) {
      return res
        .status(400)
        .json({ ok: false, message: "Liên kết đặt lại mật khẩu không hợp lệ hoặc đã được sử dụng." });
    }

    if (tokenRow.expires_at && new Date(tokenRow.expires_at).getTime() < Date.now()) {
      return res.status(400).json({ ok: false, message: "Liên kết đặt lại mật khẩu đã hết hạn." });
    }

    if (tokenRow.user_id) {
      const { error: authErr } = await supabaseAdmin.auth.admin.updateUserById(tokenRow.user_id, {
        password: newPassword,
      });
      if (authErr) {
        return res.status(500).json({ ok: false, message: `Lỗi cập nhật mật khẩu Auth: ${authErr.message}` });
      }
    }

    if (tokenRow.username) {
      const passwordHash = crypto.createHash("sha256").update(newPassword).digest("hex");
      await supabaseAdmin
        .from("player_profiles")
        .update({ password_hash: passwordHash })
        .eq("username", tokenRow.username);
    }

    await supabaseAdmin.from("password_reset_tokens").update({ used: true }).eq("id", tokenRow.id);

    return res.json({ ok: true, message: "Đổi mật khẩu thành công." });
  } catch (err) {
    console.error("Reset password error:", err);
    return res.status(500).json({ ok: false, message: "Lỗi máy chủ khi đặt lại mật khẩu." });
  }
});

// --- API quản lý và gửi email ---
app.get("/api/admin/emails", requireAdminAuth, async (req, res) => {
  try {
    const logs = await queryEmailLogsFiltered(req.query.q);
    return res.json({ ok: true, logs, emails: logs });
  } catch (err) {
    return res.status(500).json({ ok: false, message: err.message });
  }
});

app.get("/api/emails", requireAdminAuth, async (req, res) => {
  try {
    const logs = await queryEmailLogsFiltered(req.query.q);
    return res.json({ ok: true, logs, emails: logs });
  } catch (err) {
    return res.status(500).json({ ok: false, message: err.message });
  }
});

app.get("/api/email-logs", requireAdminAuth, async (req, res) => {
  try {
    const logs = await queryEmailLogsFiltered(req.query.q);
    return res.json({ ok: true, logs, emails: logs });
  } catch (err) {
    return res.status(500).json({ ok: false, message: err.message });
  }
});

app.get("/api/admin/event-registrations", requireAdminAuth, async (req, res) => {
  const eventCode = req.query.event_code || "";
  let query = supabaseAdmin
    .from("event_registrations")
    .select("*")
    .order("created_at", { ascending: false });

  if (eventCode) {
    query = query.eq("event_code", eventCode);
  }

  const { data, error } = await query;
  if (error) {
    return res.status(500).json({ ok: false, message: error.message });
  }
  return res.json({ ok: true, registrations: data || [] });
});

app.post("/api/admin/emails/send", requireAdminAuth, async (req, res) => {
  try {
    const {
      targetMode = "single",
      email,
      username,
      eventCode,
      rawListText = "",
      mailType = "notice",
      subject = "",
      bodyText = "",
      imageUrl = "",
    } = req.body || {};

    const { data: players } = await supabaseAdmin.from("player_profiles").select("*");
    const playerList = players || [];
    const validEmails = new Set(
      playerList.map((p) => (p.email || "").trim().toLowerCase()).filter(Boolean)
    );
    const emailToUsername = new Map();
    for (const p of playerList) {
      if (p.email) {
        emailToUsername.set(p.email.trim().toLowerCase(), p.username || "");
      }
    }

    let recipients = [];
    let skipped = [];

    if (targetMode === "single") {
      const cleanEmail = (email || "").trim();
      if (!cleanEmail) {
        return res.status(400).json({ ok: false, message: "Vui lòng nhập email người nhận." });
      }
      recipients.push({ email: cleanEmail, username: (username || "").trim() });
    } else if (targetMode === "all_players") {
      for (const p of playerList) {
        const em = (p.email || "").trim();
        if (em) {
          recipients.push({ email: em, username: p.username || "" });
        }
      }
    } else if (targetMode === "event_list") {
      const { data: regs, error: regErr } = await supabaseAdmin
        .from("event_registrations")
        .select("*")
        .eq("event_code", eventCode || "");

      if (regErr) {
        return res.status(500).json({ ok: false, message: regErr.message });
      }

      const seen = new Set();
      for (const r of regs || []) {
        const em = (r.email || "").trim();
        const key = em.toLowerCase();
        if (!em || seen.has(key)) continue;
        seen.add(key);

        if (validEmails.size > 0 && !validEmails.has(key)) {
          skipped.push({ email: em, username: r.username || "", reason: "Không khớp tài khoản/email game" });
          continue;
        }
        recipients.push({
          email: em,
          username: r.username || emailToUsername.get(key) || "",
        });
      }
    } else if (targetMode === "custom_list") {
      const lines = String(rawListText)
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);

      const seen = new Set();
      for (const line of lines) {
        const parts = line.split(/[,|\t;]/).map((s) => s.trim());
        const em = parts[0] || "";
        const userPart = parts[1] || "";
        const key = em.toLowerCase();

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)) {
          skipped.push({ email: em, username: userPart, reason: "Email không hợp lệ" });
          continue;
        }
        if (seen.has(key)) continue;
        seen.add(key);

        if (validEmails.size > 0 && !validEmails.has(key)) {
          skipped.push({ email: em, username: userPart, reason: "Không có trong danh sách tài khoản game" });
          continue;
        }
        recipients.push({
          email: em,
          username: userPart || emailToUsername.get(key) || "",
        });
      }
    }

    if (recipients.length === 0) {
      return res.status(400).json({
        ok: false,
        message: "Không có người nhận hợp lệ nào để gửi.",
        skipped,
      });
    }

    const results = [];
    for (const rec of recipients) {
      const r = await sendSingleEmail({
        to: rec.email,
        username: rec.username,
        mailType,
        subject,
        bodyText,
        imageUrl,
      });
      results.push(r);
    }

    const sentCount = results.filter((x) => x.status === "sent").length;
    const failedCount = results.length - sentCount;

    return res.json({
      ok: sentCount > 0,
      message: `Đã xử lý ${results.length} email (${sentCount} gửi thành công, ${failedCount} lỗi).`,
      sentCount,
      failedCount,
      skipped,
      results,
    });
  } catch (err) {
    console.error("Send email batch error:", err);
    return res.status(500).json({ ok: false, message: "Lỗi máy chủ khi gửi email." });
  }
});

// Fallback 404
app.use((req, res) => {
  res.status(404).send("Not Found");
});

app.listen(PORT, () => {
  console.log(`Họa Ý Tiên Đồ server đang chạy tại cổng ${PORT}`);
});