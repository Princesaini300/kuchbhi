import crypto from "node:crypto";

/**
 * Production Communications & Live Classroom Token Engine:
 * - Structured JSON logger + optional Sentry error capture
 * - LiveKit Cloud JWT Access Token generator (pure node:crypto HS256)
 * - Resend / Email Verification & Password Recovery sender
 * - Twilio SMS Real Phone OTP dispatcher
 */

export function logEvent(level, event, meta = {}) {
  const entry = {
    ts: new Date().toISOString(),
    level,
    event,
    ...meta
  };
  const line = JSON.stringify(entry);
  if (level === "error") console.error(line);
  else console.log(line);
}

export async function reportErrorToSentry(err, context = {}) {
  logEvent("error", "unhandled_error", { message: err?.message, stack: err?.stack, ...context });
  const dsn = process.env.SENTRY_DSN;
  if (!dsn) return false;
  try {
    const parsed = new URL(dsn);
    const projectId = parsed.pathname.replace(/^\//, "");
    const publicKey = parsed.username;
    const endpoint = `${parsed.protocol}//${parsed.host}/api/${projectId}/store/`;
    await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Sentry-Auth": `Sentry sentry_version=7, sentry_key=${publicKey}, sentry_client=aakash-sir/1.0`
      },
      body: JSON.stringify({
        event_id: crypto.randomUUID().replace(/-/g, ""),
        timestamp: new Date().toISOString(),
        platform: "node",
        environment: process.env.NODE_ENV || "production",
        message: err?.message || "Unknown server error",
        extra: context
      })
    });
    return true;
  } catch {
    return false;
  }
}

export function createLiveKitRoomToken({
  apiKey = process.env.LIVEKIT_API_KEY,
  apiSecret = process.env.LIVEKIT_API_SECRET,
  roomName,
  participantIdentity,
  participantName,
  canPublish = false,
  ttlSeconds = 7200
}) {
  if (!apiKey || !apiSecret) {
    throw new Error("LIVEKIT_API_KEY and LIVEKIT_API_SECRET are not configured.");
  }
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(
    JSON.stringify({
      iss: apiKey,
      sub: participantIdentity,
      name: participantName,
      nbf: now,
      exp: now + ttlSeconds,
      video: {
        roomJoin: true,
        room: roomName,
        canPublish: !!canPublish,
        canSubscribe: true,
        canPublishData: true
      }
    })
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", apiSecret).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}

export async function sendTransactionalEmail({ to, subject, html }) {
  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.EMAIL_FROM || "Aakash Sir <noreply@aakashsir.edu>";
  if (!apiKey) {
    logEvent("warn", "email_provider_unconfigured", { to, subject });
    return { delivered: false, reason: "RESEND_API_KEY not configured" };
  }
  const resp = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${apiKey}`
    },
    body: JSON.stringify({ from, to: [to], subject, html })
  });
  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Email delivery failed (HTTP ${resp.status}): ${errText}`);
  }
  const data = await resp.json();
  return { delivered: true, id: data.id };
}

export async function sendPhoneOtpSms({ toPhone, otpCode }) {
  const accountSid = process.env.TWILIO_ACCOUNT_SID;
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  const fromNumber = process.env.TWILIO_FROM_NUMBER;
  if (!accountSid || !authToken || !fromNumber) {
    return { delivered: false, reason: "Twilio SMS credentials not configured" };
  }
  const body = new URLSearchParams({
    To: toPhone,
    From: fromNumber,
    Body: `Your Aakash Sir verification code is ${otpCode}. Valid for 10 minutes.`
  });
  const auth = Buffer.from(`${accountSid}:${authToken}`).toString("base64");
  const resp = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${accountSid}/Messages.json`, {
    method: "POST",
    headers: {
      Authorization: `Basic ${auth}`,
      "Content-Type": "application/x-www-form-urlencoded"
    },
    body: body.toString()
  });
  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Twilio SMS failed (HTTP ${resp.status}): ${errText}`);
  }
  const data = await resp.json();
  return { delivered: true, sid: data.sid };
}
