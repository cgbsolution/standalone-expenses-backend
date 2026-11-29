// Supabase Storage helpers.
//
// Two kinds of object live here:
//   - PUBLIC (profile avatars): non-sensitive and shown everywhere, so the
//     plain HTTPS URL is stored on the row. No signing round-trip per render.
//   - PRIVATE (receipts): stored as s3://<bucket>/<path> and opened through a
//     short-lived signed URL (signObject; routes/storage.js decides who may).
//
// All calls use the service-role key, which never leaves the server.

const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
const SERVICE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SECRET_KEY || "";

function isConfigured() {
  return Boolean(SUPABASE_URL && SERVICE_KEY);
}

// Buckets we've already confirmed/created this process — avoids a network round
// trip on every upload after the first.
const ensuredBuckets = new Set();

/**
 * Create a public bucket if it doesn't exist yet. Idempotent: a 400/409 from an
 * already-existing bucket is treated as success.
 */
async function ensurePublicBucket(bucket) {
  if (ensuredBuckets.has(bucket)) return;
  if (!isConfigured()) throw new Error("Supabase storage not configured");

  const resp = await fetch(`${SUPABASE_URL}/storage/v1/bucket`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${SERVICE_KEY}`,
      apikey: SERVICE_KEY,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ id: bucket, name: bucket, public: true }),
  });

  if (resp.ok || resp.status === 400 || resp.status === 409) {
    // 400/409 → "already exists". Either way the bucket is now usable.
    ensuredBuckets.add(bucket);
    return;
  }
  const text = await resp.text().catch(() => "");
  throw new Error(`Failed to ensure bucket "${bucket}": ${resp.status} ${text}`);
}

/**
 * Upload a buffer to a public bucket (upsert) and return its public HTTPS URL.
 * @returns {Promise<string>} the public object URL
 */
async function uploadPublicObject({ bucket, path, buffer, contentType }) {
  if (!isConfigured()) throw new Error("Supabase storage not configured");
  await ensurePublicBucket(bucket);

  const encodedPath = path
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");

  const resp = await fetch(
    `${SUPABASE_URL}/storage/v1/object/${encodeURIComponent(bucket)}/${encodedPath}`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${SERVICE_KEY}`,
        apikey: SERVICE_KEY,
        "Content-Type": contentType || "application/octet-stream",
        "x-upsert": "true",
        "cache-control": "3600",
      },
      body: buffer,
    },
  );

  if (!resp.ok) {
    const text = await resp.text().catch(() => "");
    throw new Error(`Upload failed: ${resp.status} ${text}`);
  }

  return `${SUPABASE_URL}/storage/v1/object/public/${encodeURIComponent(
    bucket,
  )}/${encodedPath}`;
}

function encodeObjectPath(path) {
  return String(path)
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
}

function authHeaders(extra = {}) {
  return { Authorization: `Bearer ${SERVICE_KEY}`, apikey: SERVICE_KEY, ...extra };
}

/**
 * Upload a buffer to a PRIVATE bucket that already exists (the receipts bucket
 * is provisioned with the bot). Never overwrites: callers use unique paths.
 * @returns {Promise<string>} the s3:// URI the rest of the system stores
 */
async function uploadPrivateObject({ bucket, path, buffer, contentType }) {
  if (!isConfigured()) throw new Error("Supabase storage not configured");
  const resp = await fetch(
    `${SUPABASE_URL}/storage/v1/object/${encodeURIComponent(bucket)}/${encodeObjectPath(path)}`,
    {
      method: "POST",
      headers: authHeaders({
        "Content-Type": contentType || "application/octet-stream",
        "x-upsert": "false",
      }),
      body: buffer,
    },
  );
  if (!resp.ok) {
    const text = await resp.text().catch(() => "");
    throw new Error(`Upload failed: ${resp.status} ${text}`);
  }
  return `s3://${bucket}/${path}`;
}

/**
 * A short-lived HTTPS URL for a private object. Deciding WHO may have one is
 * the caller's job. Throws an Error carrying `.status` (Supabase's) on failure.
 */
async function signObject({ bucket, path, expiresIn = 3600 }) {
  if (!isConfigured()) {
    const err = new Error("Storage signing not configured");
    err.status = 500;
    throw err;
  }
  const resp = await fetch(
    `${SUPABASE_URL}/storage/v1/object/sign/${encodeURIComponent(bucket)}/${encodeObjectPath(path)}`,
    {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ expiresIn }),
    },
  );
  const text = await resp.text();
  let body = null;
  try {
    body = JSON.parse(text);
  } catch {
    /* non-JSON error body */
  }
  if (!resp.ok || !body?.signedURL) {
    const err = new Error(body?.message || "Failed to sign URL");
    err.status = resp.status;
    err.detail = text;
    throw err;
  }
  // signedURL is relative: "/object/sign/<bucket>/<path>?token=..."
  return `${SUPABASE_URL}/storage/v1${body.signedURL}`;
}

module.exports = { isConfigured, ensurePublicBucket, uploadPublicObject, uploadPrivateObject, signObject };
