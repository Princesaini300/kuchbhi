import crypto from "node:crypto";

/**
 * Cloudflare R2 (S3-Compatible) Presigned URL Generator using pure node:crypto AWS SigV4.
 * Zero external AWS SDK bloat; supports PUT upload & GET download presigned URLs.
 */

function hmacSha256(key, data) {
  return crypto.createHmac("sha256", key).update(data).digest();
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function encodeRfc3986(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

export function isR2Configured() {
  return Boolean(
    process.env.R2_ACCOUNT_ID &&
    process.env.R2_ACCESS_KEY_ID &&
    process.env.R2_SECRET_ACCESS_KEY &&
    process.env.R2_BUCKET_NAME
  );
}

export function createR2PresignedUrl({
  method = "PUT",
  objectKey,
  expiresSeconds = 900,
  accountId = process.env.R2_ACCOUNT_ID,
  accessKeyId = process.env.R2_ACCESS_KEY_ID,
  secretAccessKey = process.env.R2_SECRET_ACCESS_KEY,
  bucketName = process.env.R2_BUCKET_NAME,
  now = new Date()
}) {
  if (!accountId || !accessKeyId || !secretAccessKey || !bucketName) {
    throw new Error("Cloudflare R2 credentials are not configured.");
  }
  const cleanKey = String(objectKey || "").replace(/^\/+/, "");
  if (!cleanKey || cleanKey.includes("..")) {
    throw new Error("Invalid R2 object key.");
  }

  const host = `${accountId}.r2.cloudflarestorage.com`;
  const region = "auto";
  const service = "s3";
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const encodedPath = `/${encodeRfc3986(bucketName)}/${cleanKey.split("/").map(encodeRfc3986).join("/")}`;

  const queryParams = new URLSearchParams({
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${accessKeyId}/${credentialScope}`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(Math.min(604800, Math.max(60, expiresSeconds))),
    "X-Amz-SignedHeaders": "host"
  });
  // Sort keys alphabetically for AWS SigV4 canonical query string
  const sortedParams = [...queryParams.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  const canonicalQuery = sortedParams.map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`).join("&");

  const canonicalRequest = [
    method.toUpperCase(),
    encodedPath,
    canonicalQuery,
    `host:${host}\n`,
    "host",
    "UNSIGNED-PAYLOAD"
  ].join("\n");

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest)
  ].join("\n");

  const kDate = hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = crypto.createHmac("sha256", kSigning).update(stringToSign).digest("hex");

  const publicBase = process.env.R2_PUBLIC_BASE_URL ? process.env.R2_PUBLIC_BASE_URL.replace(/\/+$/, "") : null;
  return {
    presignedUrl: `https://${host}${encodedPath}?${canonicalQuery}&X-Amz-Signature=${signature}`,
    publicUrl: publicBase ? `${publicBase}/${cleanKey}` : null,
    objectKey: cleanKey,
    expiresInSeconds: expiresSeconds
  };
}
