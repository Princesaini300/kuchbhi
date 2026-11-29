import assert from "node:assert/strict";

/**
 * Automated Post-Deployment Verification Script
 * Usage:
 *   BASE_URL=https://aakash-sir-api.onrender.com ADMIN_BOOTSTRAP_SECRET=... node backend/scripts/verify-deployment.mjs
 */
const BASE_URL = (process.env.BASE_URL || "").replace(/\/+$/, "");
if (!BASE_URL.startsWith("https://")) {
  console.error("ERROR: Provide production HTTPS BASE_URL (e.g. https://aakash-sir-api.onrender.com)");
  process.exit(1);
}

async function req(path, opts = {}) {
  const res = await fetch(`${BASE_URL}${path}`, {
    ...opts,
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) }
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text };
}

async function run() {
  console.log(`Verifying deployed Aakash Sir backend at ${BASE_URL}...`);

  const health = await req("/api/health");
  assert.equal(health.status, 200, "Health endpoint must return 200");
  assert.equal(health.json?.ok, true);
  assert.equal(health.json?.postgres, "connected", "PostgreSQL must be connected");
  console.log("✓ Health & PostgreSQL connectivity verified:", health.json);

  const testEmail = `verify_${Date.now()}@aakashsir.edu`;
  const reg = await req("/api/auth/register", {
    method: "POST",
    body: JSON.stringify({
      email: testEmail,
      password: "VerifyPass#2026",
      displayName: "Verification Student",
      cbseClass: 10
    })
  });
  assert.equal(reg.status, 201, "Student registration must succeed");
  const studentToken = reg.json.token;
  console.log("✓ Registration & JWT issuance verified");

  const forbidden = await req("/api/analytics/overview", {
    headers: { Authorization: `Bearer ${studentToken}` }
  });
  assert.equal(forbidden.status, 403, "Student must be blocked from Staff Analytics");
  console.log("✓ RBAC student restriction verified");

  const mats = await req("/api/materials?cbseClass=10", {
    headers: { Authorization: `Bearer ${studentToken}` }
  });
  assert.equal(mats.status, 200, "Authenticated student can query materials");
  console.log("✓ Materials read endpoint verified");

  console.log("All automated post-deployment smoke checks passed!");
}

run().catch((err) => {
  console.error("Deployment verification failed:", err);
  process.exit(1);
});
