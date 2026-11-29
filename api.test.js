import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  hashPassword,
  verifyPassword,
  encryptSecret,
  decryptSecret,
  signJwt,
  verifyJwt,
  generateTotpSecret,
  generateTotpCode,
  verifyTotpCode,
  validateExternalAiUrl
} from "../src/security.js";
import { classifyAiHttpError, routeAiWithFallback } from "../src/aiRouter.js";
import { createLiveKitRoomToken } from "../src/comms.js";
import { createR2PresignedUrl } from "../src/storage.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("Password hashing uses random per-user scrypt salt and timing-safe verification", () => {
  const hash1 = hashPassword("StrongPass#2026");
  const hash2 = hashPassword("StrongPass#2026");
  assert.notEqual(hash1, hash2);
  assert.equal(verifyPassword("StrongPass#2026", hash1), true);
  assert.equal(verifyPassword("WrongPass", hash1), false);
});

test("AES-256-GCM encryption protects AI API keys at rest", () => {
  const keySecret = "test-master-encryption-secret-32-bytes";
  const cipher = encryptSecret("sk-custom-test-key-12345", keySecret);
  assert.ok(!cipher.includes("sk-custom-test-key"));
  assert.equal(decryptSecret(cipher, keySecret), "sk-custom-test-key-12345");
});

test("JWT signing and verification rejects tampered tokens", () => {
  const secret = "jwt-signing-secret-xyz";
  const token = signJwt({ sub: "usr_1", role: "OWNER" }, secret, 3600);
  const decoded = verifyJwt(token, secret);
  assert.equal(decoded.sub, "usr_1");
  assert.equal(decoded.role, "OWNER");
  assert.equal(verifyJwt(`${token}tamper`, secret), null);
});

test("RFC-6238 TOTP 2FA generates and verifies 6-digit codes", () => {
  const secret = generateTotpSecret();
  const code = generateTotpCode(secret);
  assert.match(code, /^\d{6}$/);
  assert.equal(verifyTotpCode(secret, code), true);
  assert.equal(verifyTotpCode(secret, "000000") && code !== "000000", false);
});

test("External AI URL validation blocks SSRF localhost and private IPs", () => {
  assert.equal(validateExternalAiUrl("https://api.groq.com/openai/v1").valid, true);
  assert.equal(validateExternalAiUrl("http://api.groq.com/openai/v1").valid, false);
  assert.equal(validateExternalAiUrl("https://127.0.0.1/v1").valid, false);
  assert.equal(validateExternalAiUrl("https://169.254.169.254/latest").valid, false);
});

test("Universal AI fallback router recovers when primary provider fails with 429", async () => {
  assert.equal(classifyAiHttpError(401, "invalid api key"), "AUTH_ERROR");
  assert.equal(classifyAiHttpError(429, "rate limit exceeded"), "RATE_LIMIT");
  assert.equal(classifyAiHttpError(503, "service unavailable"), "PROVIDER_UNAVAILABLE");

  const providers = [
    { name: "Primary Groq", baseUrl: "https://api.groq.com/openai/v1", modelName: "llama-3.3", apiKey: "k1", priority: 1, enabled: true },
    { name: "Backup OpenRouter", baseUrl: "https://openrouter.ai/api/v1", modelName: "gemini-flash", apiKey: "k2", priority: 2, enabled: true }
  ];
  const result = await routeAiWithFallback({
    providers,
    messages: [{ role: "user", content: "Explain Ohm's Law" }],
    executor: async ({ baseUrl }) => {
      if (baseUrl.includes("groq")) {
        throw new Error("Provider HTTP 429 (RATE_LIMIT)");
      }
      return { text: "V = I * R", tokensUsed: 12 };
    }
  });
  assert.equal(result.providerUsed, "Backup OpenRouter");
  assert.equal(result.fallbackTriggered, true);
  assert.equal(result.text, "V = I * R");
});

test("LiveKit Cloud room token minting enforces publish permissions", () => {
  const token = createLiveKitRoomToken({
    apiKey: "devkey123",
    apiSecret: "devsecret456",
    roomName: "aakash_class_10_live",
    participantIdentity: "student_1",
    participantName: "Aarav",
    canPublish: false
  });
  const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString("utf8"));
  assert.equal(payload.iss, "devkey123");
  assert.equal(payload.video.room, "aakash_class_10_live");
  assert.equal(payload.video.canPublish, false);
});

test("Cloudflare R2 AWS SigV4 presigned URL signs HTTPS upload endpoint safely", () => {
  const res = createR2PresignedUrl({
    method: "PUT",
    objectKey: "materials/class-10/ncert_notes.pdf",
    accountId: "acct12345",
    accessKeyId: "ak12345",
    secretAccessKey: "sk12345",
    bucketName: "aakash-sir-media"
  });
  assert.ok(res.presignedUrl.startsWith("https://acct12345.r2.cloudflarestorage.com/aakash-sir-media/materials/class-10/ncert_notes.pdf"));
  assert.ok(res.presignedUrl.includes("X-Amz-Signature="));
  assert.throws(() =>
    createR2PresignedUrl({
      method: "PUT",
      objectKey: "../etc/passwd",
      accountId: "a",
      accessKeyId: "b",
      secretAccessKey: "c",
      bucketName: "d"
    })
  );
});

test("PostgreSQL migrations 001 and 002 contain all production tables and auth columns", () => {
  const sql1 = fs.readFileSync(path.resolve(__dirname, "../sql/migrations/001_initial_schema.sql"), "utf8");
  const sql2 = fs.readFileSync(path.resolve(__dirname, "../sql/migrations/002_prod_auth_storage.sql"), "utf8");
  for (const table of ["bootstrap_state", "users", "teacher_profiles", "learning_materials", "live_sessions", "session_attendance", "quizzes", "test_attempts", "study_tasks", "ai_providers", "audit_logs"]) {
    assert.ok(sql1.includes(`CREATE TABLE IF NOT EXISTS ${table}`), `Missing table ${table}`);
  }
  assert.ok(sql2.includes("verification_tokens"));
  assert.ok(sql2.includes("otp_challenges"));
  assert.ok(sql2.includes("r2_object_key"));
});
