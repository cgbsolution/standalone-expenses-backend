const express = require("express");
const pool = require("../dbClient");
const access = require("../middleware/auth");
const { signObject } = require("../utils/supabaseStorage");

const router = express.Router();

// The expense a receipt belongs to: the EARLIEST one that references it. Expense
// bodies are written by their submitters, so anyone could paste someone else's
// receipt path into their own expense — but only after the original exists, so
// the original owner is the earliest reference.
async function receiptOwner(rawPath) {
  const { rows } = await pool.query(
    `SELECT e.*
       FROM expenses e
      WHERE EXISTS (
        SELECT 1
          FROM jsonb_array_elements(
                 CASE WHEN jsonb_typeof(e.data->'ExpenseData') = 'array'
                      THEN e.data->'ExpenseData' ELSE '[]'::jsonb END) AS item
         WHERE item->>'ReceiptUrl' = $1
            OR item->>'SasUrl' = $1
            OR EXISTS (
              SELECT 1
                FROM jsonb_array_elements(
                       CASE WHEN jsonb_typeof(item->'File') = 'array'
                            THEN item->'File' ELSE '[]'::jsonb END) AS f
               WHERE $1 IN (f->>'blob_url', f->>'url', f->>'sas_url', f->>'sasUrl',
                            f->>'SasUrl', f->>'path', f->>'link')))
      ORDER BY e.created_at ASC
      LIMIT 1`,
    [rawPath],
  );
  return rows[0] || null;
}

// A receipt uploaded from the dashboard's expense form, before it is filed.
async function uploadedBy(rawPath, email) {
  try {
    const { rows } = await pool.query(
      `SELECT 1 FROM expense_receipt_uploads WHERE blob_url = $1 AND LOWER(uploader_email) = LOWER($2) LIMIT 1`,
      [rawPath, email],
    );
    return rows.length > 0;
  } catch (err) {
    if (err.code === "42P01") return false; // table not created yet
    throw err;
  }
}

// Supabase Storage signing. Receipts live in a PRIVATE bucket, so the DB stores
// each file as an S3 URI (e.g. "s3://expense_receipt/<folder>/<file>"). The
// mobile app can't open those directly — it needs a short-lived HTTPS signed
// URL. We mint it here with the service-role key (never shipped to the client).

const SUPABASE_URL = (process.env.SUPABASE_URL || "").replace(/\/+$/, "");
const SERVICE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SECRET_KEY || "";
const DEFAULT_BUCKET = process.env.SUPABASE_STORAGE_BUCKET || "expense_receipt";
const DEFAULT_EXPIRES_IN = 60 * 60; // 1 hour

// Turn whatever the DB stored into { bucket, path }.
// Accepts:  s3://bucket/folder/file.jpg
//           bucket/folder/file.jpg
//           folder/file.jpg            (uses DEFAULT_BUCKET)
//           https://<ref>.supabase.co/storage/v1/object/(public|sign)/bucket/path
function parseStorageRef(raw) {
  if (!raw || typeof raw !== "string") return null;
  let value = raw.trim();

  // Already a full http(s) URL — extract bucket/path if it's a Supabase
  // storage URL, otherwise treat the caller's value as final (pass through).
  const httpMatch = value.match(
    /\/storage\/v1\/object\/(?:public|sign|authenticated)\/([^/]+)\/(.+?)(?:\?|$)/i
  );
  if (httpMatch) {
    return { bucket: decodeURIComponent(httpMatch[1]), path: decodeURIComponent(httpMatch[2]) };
  }
  if (/^https?:\/\//i.test(value)) return { passthrough: value };

  // Strip s3:// (or any scheme://) prefix.
  value = value.replace(/^[a-z0-9]+:\/\//i, "");

  const segments = value.split("/").filter(Boolean);
  if (!segments.length) return null;

  // If the first segment is the known bucket, peel it off; otherwise assume the
  // whole thing is a path inside the default bucket.
  if (segments[0] === DEFAULT_BUCKET) {
    return { bucket: DEFAULT_BUCKET, path: segments.slice(1).join("/") };
  }
  return { bucket: DEFAULT_BUCKET, path: segments.join("/") };
}

/**
 * @swagger
 * /storage/sign:
 *   get:
 *     summary: Return a short-lived HTTPS signed URL for a private storage object
 *     parameters:
 *       - in: query
 *         name: path
 *         required: true
 *         schema: { type: string }
 *         description: The stored blob_url (e.g. s3://expense_receipt/...) or object path
 *       - in: query
 *         name: expiresIn
 *         required: false
 *         schema: { type: integer }
 *         description: Seconds until the signed URL expires (default 3600)
 *     responses:
 *       200: { description: "{ url, expiresIn }" }
 *       400: { description: Missing or invalid path }
 *       500: { description: Signing failed / server misconfigured }
 */
router.get("/sign", async (req, res) => {
  try {
    const raw = req.query.path;
    const expiresIn = Math.min(
      Math.max(parseInt(req.query.expiresIn, 10) || DEFAULT_EXPIRES_IN, 60),
      60 * 60 * 24 * 7 // cap at 7 days
    );

    if (!raw) {
      return res.status(400).json({ error: "path is required" });
    }
    if (!SUPABASE_URL || !SERVICE_KEY) {
      console.error("[storage/sign] SUPABASE_URL or service key not configured");
      return res.status(500).json({ error: "Storage signing not configured" });
    }

    const ref = parseStorageRef(raw);
    if (!ref) {
      return res.status(400).json({ error: "Could not parse storage path" });
    }
    // Already a usable non-Supabase URL — hand it straight back.
    if (ref.passthrough) {
      return res.json({ url: ref.passthrough, expiresIn: 0 });
    }

    if (access.isLegacy(req)) {
      // No caller to check against (report mode): receipts bucket only.
      if (ref.bucket !== DEFAULT_BUCKET) return access.deny(res, "You can't open that file.");
    } else {
      const owner = await receiptOwner(raw);
      if (owner) {
        if (!(await access.canViewExpense(req, owner))) return access.deny(res, "You can't open that file.");
      } else if (!(await uploadedBy(raw, req.auth.email))) {
        // Not on any expense yet: only whoever uploaded it from the dashboard
        // (routes/expenseIntake.js) may look at it while they fill the claim in.
        return access.deny(res, "You can't open that file.");
      }
    }

    let url;
    try {
      url = await signObject({ bucket: ref.bucket, path: ref.path, expiresIn });
    } catch (err) {
      console.warn("[storage/sign] supabase sign failed:", err.status, err.detail || err.message);
      return res.status(err.status === 404 ? 404 : 502).json({ error: err.message || "Failed to sign URL" });
    }
    return res.json({ url, expiresIn });
  } catch (e) {
    console.error("[storage/sign] error:", e.message);
    return res.status(500).json({ error: "Internal error signing URL" });
  }
});

module.exports = router;
