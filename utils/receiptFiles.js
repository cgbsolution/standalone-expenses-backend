// Receipt files for expenses filed from the dashboard (form or bulk upload).
//
// They land in the same PRIVATE bucket and folder layout as the chatbot's
// uploads (bot-backend-source app/adapters/storage/s3_blob.py), so every
// screen that already opens a receipt — via /storage/sign — opens these too:
//
//   s3://<bucket>/<submitter email, sanitised>/<timestamp>_<random>_<file name>
//
// The type is read from the file's first bytes, never from its name or the
// Content-Type a browser or remote server claims. Only PDF, JPEG and PNG pass:
// the same set the chatbot accepts (app/utils/validators.py), so SAP posting
// and the OCR pipeline never meet a format they don't handle.

const crypto = require("crypto");

const RECEIPT_BUCKET = process.env.SUPABASE_STORAGE_BUCKET || "expense_receipt";
const MAX_RECEIPT_MB = Math.min(Math.max(Number(process.env.RECEIPT_MAX_MB) || 10, 1), 20);
const MAX_RECEIPT_BYTES = MAX_RECEIPT_MB * 1024 * 1024;

const TYPES = [
  { mime: "application/pdf", ext: "pdf", test: (b) => b.length >= 5 && b.toString("latin1", 0, 5) === "%PDF-" },
  { mime: "image/jpeg", ext: "jpg", test: (b) => b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  {
    mime: "image/png",
    ext: "png",
    test: (b) =>
      b.length >= 8 &&
      b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 &&
      b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a,
  },
];

/** { mime, ext } for a PDF / JPEG / PNG buffer, else null. */
function sniffReceiptType(buffer) {
  if (!Buffer.isBuffer(buffer) || !buffer.length) return null;
  const hit = TYPES.find((t) => t.test(buffer));
  return hit ? { mime: hit.mime, ext: hit.ext } : null;
}

/** A web page instead of a file — what a private Drive / OneDrive link serves. */
function looksLikeHtml(buffer) {
  if (!Buffer.isBuffer(buffer)) return false;
  const head = buffer.toString("utf8", 0, Math.min(buffer.length, 512)).trimStart().toLowerCase();
  return head.startsWith("<!doctype html") || head.startsWith("<html") || head.startsWith("<?xml") ||
    head.startsWith("<head") || head.startsWith("<body");
}

/** Same rule as the bot's `_safe_key_part`: Supabase rejects %-encoded keys. */
function safeKeyPart(value) {
  return String(value || "").replace(/[^A-Za-z0-9._-]/g, "_").replace(/^_+|_+$/g, "") || "anon";
}

/** The folder a person's receipts live in. */
function receiptFolder(email) {
  return safeKeyPart(String(email || "").trim().toLowerCase());
}

function stamp(date = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return (
    `${date.getUTCFullYear()}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}_` +
    `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}`
  );
}

/**
 * A display name ending in the extension the bytes actually are, so a PNG
 * someone named "bill.pdf" doesn't open in a PDF viewer.
 */
function receiptFileName(original, ext) {
  const base = String(original || "")
    .split(/[\\/]/)
    .pop()
    .replace(/\.[A-Za-z0-9]{1,5}$/, "")
    .replace(/[\u0000-\u001f]/g, "")
    .trim()
    .slice(0, 80);
  return `${base || "receipt"}.${ext}`;
}

/**
 * Where a new receipt goes. The random part makes the key unguessable, so a
 * receipt can't be claimed by someone who merely guesses its path before its
 * owner files the expense (/storage/sign trusts the earliest expense naming it).
 */
function receiptObjectPath(email, fileName) {
  const random = crypto.randomBytes(5).toString("hex");
  return `${receiptFolder(email)}/${stamp()}_${random}_${safeKeyPart(fileName)}`;
}

function toS3Uri(path, bucket = RECEIPT_BUCKET) {
  return `s3://${bucket}/${path}`;
}

/**
 * Did this person upload this receipt? True only for s3://<receipt bucket>/<their folder>/…,
 * which only the upload routes (and the chatbot, for the same person) write to.
 */
function isOwnReceipt(blobUrl, email) {
  const match = /^s3:\/\/([^/]+)\/([^/]+)\/(.+)$/.exec(String(blobUrl || "").trim());
  if (!match) return false;
  const [, bucket, folder, rest] = match;
  if (bucket !== RECEIPT_BUCKET || rest.includes("..")) return false;
  return folder.toLowerCase() === receiptFolder(email).toLowerCase();
}

function sha256(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

module.exports = {
  RECEIPT_BUCKET,
  MAX_RECEIPT_BYTES,
  MAX_RECEIPT_MB,
  sniffReceiptType,
  looksLikeHtml,
  safeKeyPart,
  receiptFolder,
  receiptFileName,
  receiptObjectPath,
  toS3Uri,
  isOwnReceipt,
  sha256,
};
