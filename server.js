import http from "node:http";
import path from "node:path";
import fs from "node:fs";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import express from "express";
import cors from "cors";
import helmet from "helmet";
import multer from "multer";
import pg from "pg";
import dotenv from "dotenv";
import { WebSocketServer } from "ws";
import {
  hashPassword,
  verifyPassword,
  encryptSecret,
  decryptSecret,
  signJwt,
  verifyJwt,
  generateTotpSecret,
  verifyTotpCode,
  validateExternalAiUrl
} from "./security.js";
import { routeAiWithFallback } from "./aiRouter.js";
import {
  logEvent,
  reportErrorToSentry,
  createLiveKitRoomToken,
  sendTransactionalEmail,
  sendPhoneOtpSms
} from "./comms.js";
import { isR2Configured, createR2PresignedUrl } from "./storage.js";

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const uploadDir = path.resolve(__dirname, "../uploads");
fs.mkdirSync(uploadDir, { recursive: true });

const PORT = Number(process.env.PORT || 10000);
const pool = process.env.DATABASE_URL
  ? new pg.Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
    })
  : null;

const app = express();
app.set("trust proxy", 1);
app.use(
  helmet({
    hsts: { maxAge: 31536000, includeSubDomains: true },
    contentSecurityPolicy: false
  })
);
app.use(
  cors({
    origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",").map((s) => s.trim()) : "*",
    methods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"]
  })
);
app.use(express.json({ limit: "2mb" }));
app.use((req, res, next) => {
  const start = Date.now();
  res.on("finish", () => {
    logEvent("info", "http_request", {
      method: req.method,
      path: req.path,
      status: res.statusCode,
      durationMs: Date.now() - start
    });
  });
  next();
});
app.use(express.static(path.resolve(__dirname, "../public")));
app.use("/uploads", express.static(uploadDir));

const upload = multer({
  dest: uploadDir,
  limits: { fileSize: 25 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    const allowed = ["application/pdf", "video/mp4", "video/webm", "image/png", "image/jpeg", "image/webp"];
    if (allowed.includes(file.mimetype)) cb(null, true);
    else cb(new Error("Only PDF, MP4/WebM video, and PNG/JPEG/WebP images are permitted."));
  }
});

function requireDb(res) {
  if (!pool) {
    res.status(503).json({ error: "PostgreSQL DATABASE_URL is not configured." });
    return false;
  }
  return true;
}

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) return res.status(401).json({ error: "Missing Bearer token." });
  const claims = verifyJwt(header.slice(7));
  if (!claims) return res.status(401).json({ error: "Invalid or expired token." });
  req.user = claims;
  next();
}

function requireRoles(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return res.status(403).json({ error: `Requires one of roles: ${roles.join(", ")}` });
    }
    next();
  };
}

async function logAudit(actorId, actorEmail, action, targetType, targetId, details) {
  if (!pool) return;
  await pool.query(
    `INSERT INTO audit_logs (id, actor_id, actor_email, action, target_type, target_id, details)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [`aud_${crypto.randomUUID().slice(0, 14)}`, actorId, actorEmail, action, targetType, targetId, details]
  );
}

app.get("/api/health", async (_req, res) => {
  let dbConnected = false;
  if (pool) {
    try {
      await pool.query("SELECT 1");
      dbConnected = true;
    } catch {
      dbConnected = false;
    }
  }
  res.json({
    ok: true,
    service: "aakash-sir-backend",
    environment: process.env.NODE_ENV || "development",
    postgres: dbConnected ? "connected" : "unconfigured",
    objectStorage: isR2Configured() ? "cloudflare-r2" : "local-ephemeral",
    liveClassroom: process.env.LIVEKIT_URL ? "livekit-cloud" : "websocket-signaling",
    emailProvider: process.env.RESEND_API_KEY ? "resend" : "unconfigured",
    smsOtpProvider: process.env.TWILIO_ACCOUNT_SID ? "twilio" : "unconfigured",
    timestamp: new Date().toISOString()
  });
});

// --- Auth, Email Verification, Password Recovery, Phone OTP & 2FA ---

app.post("/api/auth/register", async (req, res) => {
  if (!requireDb(res)) return;
  try {
    const { email, password, displayName, cbseClass = 10, preferredLanguage = "en" } = req.body || {};
    if (!email || !password || String(password).length < 6) {
      return res.status(400).json({ error: "Valid email and password (6+ chars) are required." });
    }
    const id = `usr_${crypto.randomUUID().slice(0, 16)}`;
    const pwdHash = hashPassword(password);
    const cleanClass = Math.min(12, Math.max(9, Number(cbseClass) || 10));
    const lang = preferredLanguage === "hi" ? "hi" : "en";
    const cleanEmail = String(email).trim().toLowerCase();

    const result = await pool.query(
      `INSERT INTO users (id, email, display_name, password_hash, role, cbse_class, preferred_language)
       VALUES ($1, $2, $3, $4, 'STUDENT', $5, $6)
       RETURNING id, email, display_name, role, cbse_class, preferred_language, totp_enabled, email_verified`,
      [id, cleanEmail, String(displayName || "CBSE Scholar").slice(0, 120), pwdHash, cleanClass, lang]
    );
    const user = result.rows[0];

    const rawToken = crypto.randomBytes(24).toString("hex");
    const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
    await pool.query(
      `INSERT INTO verification_tokens (token_hash, user_id, purpose, expires_at)
       VALUES ($1, $2, 'EMAIL_VERIFY', NOW() + INTERVAL '24 hours')`,
      [tokenHash, user.id]
    );
    const publicBase = process.env.APP_PUBLIC_BASE_URL || "https://aakash-sir-api.onrender.com";
    const verifyUrl = `${publicBase}/api/auth/verify-email?token=${rawToken}`;
    const emailResult = await sendTransactionalEmail({
      to: cleanEmail,
      subject: "Verify your Aakash Sir account",
      html: `<p>Namaste ${user.display_name},</p><p>Verify your email by clicking: <a href="${verifyUrl}">${verifyUrl}</a></p>`
    });

    const token = signJwt({ sub: user.id, email: user.email, role: user.role });
    res.status(201).json({ token, user, emailVerificationDelivered: emailResult.delivered });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get("/api/auth/verify-email", async (req, res) => {
  if (!requireDb(res)) return;
  const rawToken = String(req.query.token || "");
  if (!rawToken) return res.status(400).json({ error: "Missing verification token." });
  const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
  const { rows } = await pool.query(
    `SELECT * FROM verification_tokens
     WHERE token_hash = $1 AND purpose = 'EMAIL_VERIFY' AND used_at IS NULL AND expires_at > NOW()`,
    [tokenHash]
  );
  if (!rows[0]) return res.status(400).json({ error: "Verification token is invalid or expired." });
  await pool.query(`UPDATE users SET email_verified = TRUE, updated_at = NOW() WHERE id = $1`, [rows[0].user_id]);
  await pool.query(`UPDATE verification_tokens SET used_at = NOW() WHERE token_hash = $1`, [tokenHash]);
  res.json({ verified: true });
});

app.post("/api/auth/password-reset/request", async (req, res) => {
  if (!requireDb(res)) return;
  const cleanEmail = String(req.body?.email || "").trim().toLowerCase();
  const { rows } = await pool.query(`SELECT id, display_name FROM users WHERE email = $1`, [cleanEmail]);
  if (rows[0]) {
    const rawToken = crypto.randomBytes(24).toString("hex");
    const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
    await pool.query(
      `INSERT INTO verification_tokens (token_hash, user_id, purpose, expires_at)
       VALUES ($1, $2, 'PASSWORD_RESET', NOW() + INTERVAL '30 minutes')`,
      [tokenHash, rows[0].id]
    );
    const publicBase = process.env.APP_PUBLIC_BASE_URL || "https://aakash-sir-api.onrender.com";
    await sendTransactionalEmail({
      to: cleanEmail,
      subject: "Reset your Aakash Sir password",
      html: `<p>Password reset token (valid 30m): <strong>${rawToken}</strong></p><p>Submit to ${publicBase}/api/auth/password-reset/confirm</p>`
    });
  }
  res.json({ ok: true, message: "If that email exists, a password recovery message has been sent." });
});

app.post("/api/auth/password-reset/confirm", async (req, res) => {
  if (!requireDb(res)) return;
  const { token, newPassword } = req.body || {};
  if (!token || !newPassword || String(newPassword).length < 6) {
    return res.status(400).json({ error: "Valid token and newPassword (6+ chars) required." });
  }
  const tokenHash = crypto.createHash("sha256").update(String(token)).digest("hex");
  const { rows } = await pool.query(
    `SELECT * FROM verification_tokens
     WHERE token_hash = $1 AND purpose = 'PASSWORD_RESET' AND used_at IS NULL AND expires_at > NOW()`,
    [tokenHash]
  );
  if (!rows[0]) return res.status(400).json({ error: "Invalid or expired reset token." });
  const newHash = hashPassword(newPassword);
  await pool.query(`UPDATE users SET password_hash = $1, updated_at = NOW() WHERE id = $2`, [newHash, rows[0].user_id]);
  await pool.query(`UPDATE verification_tokens SET used_at = NOW() WHERE token_hash = $1`, [tokenHash]);
  res.json({ reset: true });
});

app.post("/api/auth/otp/send", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  const phone = String(req.body?.phoneNumber || "").trim();
  if (!/^\+\d{8,15}$/.test(phone)) {
    return res.status(400).json({ error: "Phone number must be in E.164 format (e.g. +919876543210)." });
  }
  const otpCode = String(crypto.randomInt(100000, 999999));
  const otpHash = crypto.createHash("sha256").update(`${phone}:${otpCode}`).digest("hex");
  const id = `otp_${crypto.randomUUID().slice(0, 12)}`;
  await pool.query(
    `INSERT INTO otp_challenges (id, user_id, phone_number, otp_hash, expires_at)
     VALUES ($1, $2, $3, $4, NOW() + INTERVAL '10 minutes')`,
    [id, req.user.sub, phone, otpHash]
  );
  const smsResult = await sendPhoneOtpSms({ toPhone: phone, otpCode });
  if (!smsResult.delivered) {
    return res.status(503).json({ error: smsResult.reason });
  }
  res.json({ challengeId: id, delivered: true });
});

app.post("/api/auth/otp/verify", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  const { challengeId, phoneNumber, code } = req.body || {};
  const { rows } = await pool.query(
    `SELECT * FROM otp_challenges WHERE id = $1 AND user_id = $2 AND verified_at IS NULL AND expires_at > NOW()`,
    [challengeId, req.user.sub]
  );
  const ch = rows[0];
  if (!ch || ch.attempts >= 5) return res.status(400).json({ error: "OTP challenge expired or locked." });
  const expectedHash = crypto.createHash("sha256").update(`${phoneNumber}:${String(code || "").trim()}`).digest("hex");
  if (expectedHash !== ch.otp_hash) {
    await pool.query(`UPDATE otp_challenges SET attempts = attempts + 1 WHERE id = $1`, [ch.id]);
    return res.status(400).json({ error: "Incorrect OTP code." });
  }
  await pool.query(`UPDATE otp_challenges SET verified_at = NOW() WHERE id = $1`, [ch.id]);
  await pool.query(`UPDATE users SET phone_number = $1, phone_verified = TRUE, updated_at = NOW() WHERE id = $2`, [
    phoneNumber,
    req.user.sub
  ]);
  res.json({ phoneVerified: true });
});

app.post("/api/auth/login", async (req, res) => {
  if (!requireDb(res)) return;
  try {
    const { email, password, totpCode } = req.body || {};
    const { rows } = await pool.query(`SELECT * FROM users WHERE email = $1`, [String(email || "").trim().toLowerCase()]);
    const user = rows[0];
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: "Invalid email or password." });
    }
    if (user.totp_enabled) {
      const secret = decryptSecret(user.totp_secret_encrypted);
      if (!verifyTotpCode(secret, totpCode)) {
        return res.status(401).json({ error: "Valid 6-digit 2FA code required.", requires2fa: true });
      }
    }
    const token = signJwt({ sub: user.id, email: user.email, role: user.role });
    res.json({
      token,
      user: {
        id: user.id,
        email: user.email,
        display_name: user.display_name,
        role: user.role,
        cbse_class: user.cbse_class,
        preferred_language: user.preferred_language,
        totp_enabled: user.totp_enabled,
        email_verified: user.email_verified,
        phone_verified: user.phone_verified
      }
    });
  } catch (err) {
    await reportErrorToSentry(err, { route: "/api/auth/login" });
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/oauth2/google", async (req, res) => {
  if (!requireDb(res)) return;
  try {
    const { idToken } = req.body || {};
    if (!idToken) return res.status(400).json({ error: "Google idToken is required." });
    const resp = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`);
    if (!resp.ok) return res.status(401).json({ error: "Google ID token verification failed." });
    const info = await resp.json();
    if (process.env.GOOGLE_CLIENT_ID && info.aud !== process.env.GOOGLE_CLIENT_ID) {
      return res.status(401).json({ error: "Google token audience mismatch." });
    }
    const email = String(info.email || "").toLowerCase();
    const sub = String(info.sub || "");
    const name = String(info.name || "CBSE Scholar").slice(0, 120);

    const existing = await pool.query(`SELECT * FROM users WHERE google_sub = $1 OR email = $2 LIMIT 1`, [sub, email]);
    let user = existing.rows[0];
    if (!user) {
      const id = `usr_${crypto.randomUUID().slice(0, 16)}`;
      const inserted = await pool.query(
        `INSERT INTO users (id, email, display_name, google_sub, role, email_verified) VALUES ($1, $2, $3, $4, 'STUDENT', TRUE) RETURNING *`,
        [id, email, name, sub]
      );
      user = inserted.rows[0];
    }
    const token = signJwt({ sub: user.id, email: user.email, role: user.role });
    res.json({ token, user: { id: user.id, email: user.email, display_name: user.display_name, role: user.role, cbse_class: user.cbse_class } });
  } catch (err) {
    await reportErrorToSentry(err, { route: "/api/auth/oauth2/google" });
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/2fa/setup", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  const secret = generateTotpSecret();
  const enc = encryptSecret(secret);
  await pool.query(`UPDATE users SET totp_secret_encrypted = $1 WHERE id = $2`, [enc, req.user.sub]);
  res.json({
    secret,
    otpauthUri: `otpauth://totp/AakashSir:${encodeURIComponent(req.user.email)}?secret=${secret}&issuer=AakashSir`
  });
});

app.post("/api/auth/2fa/enable", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  const { code } = req.body || {};
  const { rows } = await pool.query(`SELECT totp_secret_encrypted FROM users WHERE id = $1`, [req.user.sub]);
  if (!rows[0]?.totp_secret_encrypted) return res.status(400).json({ error: "Run 2FA setup first." });
  const secret = decryptSecret(rows[0].totp_secret_encrypted);
  if (!verifyTotpCode(secret, code)) return res.status(400).json({ error: "Invalid 6-digit 2FA code." });
  await pool.query(`UPDATE users SET totp_enabled = TRUE WHERE id = $1`, [req.user.sub]);
  res.json({ enabled: true });
});

app.post("/api/auth/claim-owner", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  const { bootstrapSecret, adminPassword } = req.body || {};
  if (process.env.ADMIN_BOOTSTRAP_SECRET && bootstrapSecret !== process.env.ADMIN_BOOTSTRAP_SECRET) {
    return res.status(403).json({ error: "Invalid ADMIN_BOOTSTRAP_SECRET." });
  }
  if (!adminPassword || String(adminPassword).length < 8) {
    return res.status(400).json({ error: "Admin password must be at least 8 characters." });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query(`SELECT id FROM bootstrap_state WHERE id = 1`);
    if (existing.rows.length > 0) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Platform Owner has already been claimed." });
    }
    const adminHash = hashPassword(adminPassword);
    await client.query(
      `INSERT INTO bootstrap_state (id, owner_user_id, owner_email, admin_password_hash) VALUES (1, $1, $2, $3)`,
      [req.user.sub, req.user.email, adminHash]
    );
    await client.query(`UPDATE users SET role = 'OWNER' WHERE id = $1`, [req.user.sub]);
    await client.query("COMMIT");
    await logAudit(req.user.sub, req.user.email, "CLAIM_OWNER", "ADMIN", req.user.sub, "Platform Owner bootstrapped");
    const newToken = signJwt({ sub: req.user.sub, email: req.user.email, role: "OWNER" });
    res.json({ claimed: true, role: "OWNER", token: newToken });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

// --- Admin Teacher Profile Creation & Management ---

app.post("/api/admin/teachers", authMiddleware, requireRoles("OWNER", "SUPER_ADMIN", "ADMIN"), async (req, res) => {
  if (!requireDb(res)) return;
  try {
    const {
      email,
      displayName,
      password,
      adminPassword,
      subjects = ["Science"],
      classes = [10],
      canHostLive = true,
      canUploadContent = true,
      canCreateTests = true
    } = req.body || {};

    const boot = await pool.query(`SELECT admin_password_hash FROM bootstrap_state WHERE id = 1`);
    if (boot.rows[0] && !verifyPassword(adminPassword, boot.rows[0].admin_password_hash)) {
      return res.status(403).json({ error: "Valid Admin Password is required to create a Teacher profile." });
    }
    if (!email || !displayName) {
      return res.status(400).json({ error: "Teacher email and displayName are required." });
    }
    const cleanEmail = String(email).trim().toLowerCase();
    const existing = await pool.query(`SELECT id FROM users WHERE email = $1`, [cleanEmail]);
    let teacherId = existing.rows[0]?.id;

    if (!teacherId) {
      teacherId = `tchr_${crypto.randomUUID().slice(0, 14)}`;
      const pwdHash = password ? hashPassword(password) : null;
      await pool.query(
        `INSERT INTO users (id, email, display_name, password_hash, role, email_verified) VALUES ($1, $2, $3, $4, 'TEACHER', TRUE)`,
        [teacherId, cleanEmail, String(displayName).slice(0, 120), pwdHash]
      );
    } else {
      await pool.query(`UPDATE users SET role = 'TEACHER', display_name = $1 WHERE id = $2`, [String(displayName).slice(0, 120), teacherId]);
    }

    await pool.query(
      `INSERT INTO teacher_profiles (user_id, subjects, classes, can_host_live, can_upload_content, can_create_tests, status, created_by)
       VALUES ($1, $2, $3, $4, $5, $6, 'ACTIVE', $7)
       ON CONFLICT (user_id) DO UPDATE SET
         subjects = EXCLUDED.subjects,
         classes = EXCLUDED.classes,
         can_host_live = EXCLUDED.can_host_live,
         can_upload_content = EXCLUDED.can_upload_content,
         can_create_tests = EXCLUDED.can_create_tests,
         updated_at = NOW()`,
      [teacherId, subjects, classes, !!canHostLive, !!canUploadContent, !!canCreateTests, req.user.sub]
    );
    await logAudit(req.user.sub, req.user.email, "CREATE_TEACHER", "TEACHER", teacherId, `Teacher ${cleanEmail} configured`);
    res.status(201).json({ teacherId, email: cleanEmail, displayName, subjects, classes, status: "ACTIVE" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get("/api/admin/teachers", authMiddleware, requireRoles("OWNER", "SUPER_ADMIN", "ADMIN"), async (_req, res) => {
  if (!requireDb(res)) return;
  const { rows } = await pool.query(
    `SELECT u.id, u.email, u.display_name, t.subjects, t.classes, t.can_host_live, t.can_upload_content, t.can_create_tests, t.status
     FROM teacher_profiles t JOIN users u ON u.id = t.user_id ORDER BY t.created_at DESC`
  );
  res.json({ teachers: rows });
});

// --- Cloudflare R2 Presigned Uploads & Materials ---

app.post("/api/storage/presign-upload", authMiddleware, requireRoles("OWNER", "SUPER_ADMIN", "ADMIN", "TEACHER"), async (req, res) => {
  if (!isR2Configured()) {
    return res.status(503).json({ error: "Cloudflare R2 credentials not configured." });
  }
  try {
    const { fileName, cbseClass = 10, folder = "materials" } = req.body || {};
    const safeName = String(fileName || "lesson.pdf").replace(/[^a-zA-Z0-9._-]/g, "_");
    const objectKey = `${folder}/class-${cbseClass}/${Date.now()}_${safeName}`;
    const signed = createR2PresignedUrl({ method: "PUT", objectKey, expiresSeconds: 900 });
    res.json(signed);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.post("/api/materials/upload", authMiddleware, requireRoles("OWNER", "SUPER_ADMIN", "ADMIN", "TEACHER"), upload.single("file"), async (req, res) => {
  if (!requireDb(res)) return;
  try {
    const {
      title,
      description = "",
      cbseClass = 10,
      subject = "Science",
      chapter = "General",
      materialType = "PDF_NOTES",
      summaryText = "",
      r2ObjectKey = null,
      externalUrl = null
    } = req.body || {};
    const id = `mat_${crypto.randomUUID().slice(0, 14)}`;
    const contentUrl = externalUrl || (req.file ? `/uploads/${req.file.filename}` : null);
    await pool.query(
      `INSERT INTO learning_materials (id, title, description, cbse_class, subject, chapter, material_type, content_url, r2_object_key, summary_text, author_id, author_name)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [id, String(title || "Lesson Material"), description, Number(cbseClass), subject, chapter, materialType, contentUrl, r2ObjectKey, summaryText, req.user.sub, req.user.email]
    );
    res.status(201).json({ id, contentUrl, r2ObjectKey });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

app.get("/api/materials", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  const cls = Number(req.query.cbseClass || 10);
  const { rows } = await pool.query(
    `SELECT * FROM learning_materials WHERE published = TRUE AND cbse_class = $1 ORDER BY created_at DESC LIMIT 100`,
    [cls]
  );
  res.json({ materials: rows });
});

// --- Live Classroom (LiveKit Cloud + WebSocket Signaling) & Attendance ---

app.post("/api/live/sessions", authMiddleware, requireRoles("OWNER", "SUPER_ADMIN", "ADMIN", "TEACHER"), async (req, res) => {
  if (!requireDb(res)) return;
  const { title, cbseClass = 10, subject = "Science", chapter = "Live Class", status = "LIVE" } = req.body || {};
  const id = `live_${crypto.randomUUID().slice(0, 14)}`;
  const roomName = `aakash_class_${cbseClass}_${id}`;
  await pool.query(
    `INSERT INTO live_sessions (id, title, cbse_class, subject, chapter, author_id, teacher_name, status, livekit_room_name)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [id, title, Number(cbseClass), subject, chapter, req.user.sub, req.user.email, status, roomName]
  );
  res.status(201).json({ id, status, roomName });
});

app.post("/api/live/sessions/:id/token", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  try {
    const { rows } = await pool.query(`SELECT livekit_room_name FROM live_sessions WHERE id = $1`, [req.params.id]);
    const roomName = rows[0]?.livekit_room_name || `aakash_${req.params.id}`;
    const canPublish = ["OWNER", "SUPER_ADMIN", "ADMIN", "TEACHER"].includes(req.user.role);
    const token = createLiveKitRoomToken({
      roomName,
      participantIdentity: req.user.sub,
      participantName: req.user.email,
      canPublish
    });
    res.json({ livekitUrl: process.env.LIVEKIT_URL || null, roomName, token, canPublish });
  } catch (err) {
    res.status(503).json({ error: err.message });
  }
});

app.post("/api/live/sessions/:id/attendance", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  const { activeSeconds = 0, interactionsCount = 0 } = req.body || {};
  const status = activeSeconds >= 300 || interactionsCount >= 2 ? "PRESENT" : "PARTIAL";
  await pool.query(
    `INSERT INTO session_attendance (session_id, student_id, active_seconds, interactions_count, status)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (session_id, student_id) DO UPDATE SET
       active_seconds = GREATEST(session_attendance.active_seconds, EXCLUDED.active_seconds),
       interactions_count = GREATEST(session_attendance.interactions_count, EXCLUDED.interactions_count),
       status = EXCLUDED.status,
       updated_at = NOW()`,
    [req.params.id, req.user.sub, Number(activeSeconds), Number(interactionsCount), status]
  );
  res.json({ status });
});

// --- Offline Sync Batch ---

app.post("/api/sync/batch", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  const { studyTasks = [], testAttempts = [] } = req.body || {};
  for (const t of studyTasks) {
    await pool.query(
      `INSERT INTO study_tasks (id, user_id, title, subject, chapter, task_type, scheduled_date, duration_minutes, completed, missed, priority)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
       ON CONFLICT (id) DO UPDATE SET completed = EXCLUDED.completed, missed = EXCLUDED.missed, scheduled_date = EXCLUDED.scheduled_date, updated_at = NOW()`,
      [t.id, req.user.sub, t.title, t.subject, t.chapter, t.taskType || "CONCEPT", t.scheduledDate, t.durationMinutes || 30, !!t.completed, !!t.missed, t.priority || 2]
    );
  }
  for (const a of testAttempts) {
    await pool.query(
      `INSERT INTO test_attempts (id, user_id, quiz_id, title, subject, chapter, cbse_class, score, total_marks, accuracy_percent, weak_topic, mode)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (id) DO NOTHING`,
      [a.id, req.user.sub, a.quizId, a.title, a.subject, a.chapter, a.cbseClass || 10, a.score, a.totalMarks, a.accuracyPercent, a.weakTopic || null, a.mode || "CHAPTER_TEST"]
    );
  }
  res.json({ syncedTasks: studyTasks.length, syncedAttempts: testAttempts.length });
});

// --- Universal AI Provider Management & Chat ---

app.post("/api/admin/ai-providers", authMiddleware, requireRoles("OWNER", "SUPER_ADMIN", "ADMIN"), async (req, res) => {
  if (!requireDb(res)) return;
  const { name, baseUrl, modelName, apiKey, priority = 1, enabled = true, timeoutSeconds = 45 } = req.body || {};
  const check = validateExternalAiUrl(baseUrl);
  if (!check.valid) return res.status(400).json({ error: check.reason });
  const id = `ai_${crypto.randomUUID().slice(0, 12)}`;
  const encKey = apiKey ? encryptSecret(apiKey) : null;
  await pool.query(
    `INSERT INTO ai_providers (id, owner_id, name, base_url, model_name, api_key_encrypted, priority, enabled, timeout_seconds)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [id, req.user.sub, name, check.url, modelName, encKey, Number(priority), !!enabled, Number(timeoutSeconds)]
  );
  res.status(201).json({ id, name, baseUrl: check.url, modelName, priority, enabled });
});

app.post("/api/ai/chat", authMiddleware, async (req, res) => {
  if (!requireDb(res)) return;
  try {
    const { prompt, cbseClass = 10, language = "en" } = req.body || {};
    const { rows } = await pool.query(`SELECT * FROM ai_providers WHERE enabled = TRUE ORDER BY priority ASC`);
    const providers = rows.map((r) => ({
      name: r.name,
      baseUrl: r.base_url,
      modelName: r.model_name,
      apiKey: r.api_key_encrypted ? decryptSecret(r.api_key_encrypted) : "",
      priority: r.priority,
      enabled: r.enabled,
      timeoutSeconds: r.timeout_seconds
    }));
    if (process.env.DEFAULT_AI_API_KEY && process.env.DEFAULT_AI_BASE_URL) {
      providers.push({
        name: "Server Default AI",
        baseUrl: process.env.DEFAULT_AI_BASE_URL,
        modelName: process.env.DEFAULT_AI_MODEL || "llama-3.3-70b-versatile",
        apiKey: process.env.DEFAULT_AI_API_KEY,
        priority: 99,
        enabled: true,
        timeoutSeconds: 45
      });
    }
    const result = await routeAiWithFallback({
      providers,
      messages: [
        { role: "system", content: `You are Aakash Sir AI Super Teacher for CBSE Class ${cbseClass}. Respond in ${language === "hi" ? "Hindi" : "English"}.` },
        { role: "user", content: String(prompt || "") }
      ]
    });
    await pool.query(
      `INSERT INTO ai_usage_logs (id, user_id, provider, model, feature, tokens_used, latency_ms, fallback_triggered, status)
       VALUES ($1, $2, $3, $4, 'CHAT', $5, $6, $7, 'SUCCESS')`,
      [`log_${crypto.randomUUID().slice(0, 14)}`, req.user.sub, result.providerUsed, result.modelUsed, result.tokensUsed, result.latencyMs, result.fallbackTriggered]
    );
    res.json(result);
  } catch (err) {
    await reportErrorToSentry(err, { route: "/api/ai/chat" });
    res.status(502).json({ error: err.message });
  }
});

// --- Analytics & Audit Logs ---

app.get("/api/analytics/overview", authMiddleware, requireRoles("OWNER", "SUPER_ADMIN", "ADMIN", "TEACHER"), async (_req, res) => {
  if (!requireDb(res)) return;
  const [users, materials, live, attempts, aiLogs] = await Promise.all([
    pool.query(`SELECT role, COUNT(*)::int AS count FROM users GROUP BY role`),
    pool.query(`SELECT COUNT(*)::int AS count FROM learning_materials WHERE published = TRUE`),
    pool.query(`SELECT COUNT(*)::int AS count FROM live_sessions`),
    pool.query(`SELECT COUNT(*)::int AS count, COALESCE(AVG(accuracy_percent), 0)::int AS avg_accuracy FROM test_attempts`),
    pool.query(`SELECT COUNT(*)::int AS count, COALESCE(AVG(latency_ms), 0)::int AS avg_latency_ms FROM ai_usage_logs`)
  ]);
  res.json({
    usersByRole: users.rows,
    materialsCount: materials.rows[0].count,
    liveSessionsCount: live.rows[0].count,
    attemptsCount: attempts.rows[0].count,
    averageAccuracyPercent: attempts.rows[0].avg_accuracy,
    aiRequestsCount: aiLogs.rows[0].count,
    aiAvgLatencyMs: aiLogs.rows[0].avg_latency_ms
  });
});

app.get("/api/admin/audit-logs", authMiddleware, requireRoles("OWNER", "SUPER_ADMIN", "ADMIN"), async (_req, res) => {
  if (!requireDb(res)) return;
  const { rows } = await pool.query(`SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100`);
  res.json({ logs: rows });
});

app.use((err, _req, res, _next) => {
  reportErrorToSentry(err, { stage: "express_error_middleware" });
  res.status(500).json({ error: err?.message || "Internal server error." });
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws/live" });
const rooms = new Map();

wss.on("connection", (ws, req) => {
  const url = new URL(req.url || "/", `https://${req.headers.host || "render.internal"}`);
  const roomId = url.searchParams.get("sessionId") || "default";
  if (!rooms.has(roomId)) rooms.set(roomId, new Set());
  rooms.get(roomId).add(ws);

  ws.on("message", (raw) => {
    const peers = rooms.get(roomId);
    if (!peers) return;
    for (const peer of peers) {
      if (peer !== ws && peer.readyState === 1) {
        peer.send(raw.toString());
      }
    }
  });

  ws.on("close", () => {
    rooms.get(roomId)?.delete(ws);
  });
});

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  server.listen(PORT, () => {
    logEvent("info", "server_started", { port: PORT, env: process.env.NODE_ENV || "development" });
  });
}

export { app, server };
