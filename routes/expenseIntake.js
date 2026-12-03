// Filing expenses from the dashboard — the form and the Excel bulk upload.
//
//   GET  /expense-intake/options              what the form needs: categories, approver, limits
//   POST /expense-intake/receipts             upload a receipt (multipart field "file")
//   POST /expense-intake/receipts/from-url    fetch a receipt from a public link and store it
//   POST /expense-intake/validate             check claims without saving (errors + warnings)
//   POST /expense-intake/submit               check again and file them for approval
//
// Claims are written in the same shape as the chatbot's manual-entry path
// (bot-backend-source app/handlers/manual_submission.py → _build_manual_payload),
// through the same createExpense as POST /master-expense: same approver
// routing, same history entry, same notifications. Receipts go to the same
// private bucket the chatbot uses, so every screen that opens a receipt today
// opens these too.
//
// Everything is decided for the signed-in caller: who submits, who approves,
// which categories and policy limits apply. Nothing in the body can change that.

const express = require("express");
const multer = require("multer");
const pool = require("../dbClient");
const access = require("../middleware/auth");
const { createExpense, resolveApprover } = require("./masterExpense");
const { createLimiter } = require("../utils/rateLimit");
const storage = require("../utils/supabaseStorage");
const receipts = require("../utils/receiptFiles");
const { fetchRemoteFile, RemoteFileError } = require("../utils/remoteFile");

const router = express.Router();

const LIMITS = {
  maxBillsPerRequest: 200,
  maxFilesPerBill: 10, // the chatbot's MAX_ATTACHMENTS
  maxAmount: 10_000_000,
  maxTitle: 120,
  maxVendor: 120,
  maxDescription: 500,
};
const ACCEPTED_TYPES = ["application/pdf", "image/jpeg", "image/png"];
const PREVIEW_TTL_SECONDS = 60 * 60;
const IST_OFFSET_MS = 330 * 60 * 1000;

const WINDOW_MS = 15 * 60 * 1000;
const uploadLimiter = createLimiter({ windowMs: WINDOW_MS, max: 400 });
const fetchLimiter = createLimiter({ windowMs: WINDOW_MS, max: 250 });
const checkLimiter = createLimiter({ windowMs: WINDOW_MS, max: 120 });

const receiptUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: receipts.MAX_RECEIPT_BYTES, files: 1 },
});

class IntakeError extends Error {
  constructor(status, message, extra = {}) {
    super(message);
    this.status = status;
    Object.assign(this, extra);
  }
}

// ── The caller ───────────────────────────────────────────────────────────────

/** The signed-in workspace member, or a response already sent. */
function caller(req, res) {
  if (!req.auth) {
    res.status(401).json({ error: "Please sign in." });
    return null;
  }
  if (!req.auth.tenant) {
    access.deny(res, "Expenses are filed by members of a workspace.");
    return null;
  }
  return req.auth;
}

function limited(res, limiter, key) {
  const wait = limiter(key);
  if (!wait) return false;
  res.set("Retry-After", String(wait));
  res.status(429).json({ error: `Too many requests. Try again in ${Math.ceil(wait / 60)} minute(s).` });
  return true;
}

async function loadSubmitter(email) {
  const { rows } = await pool.query(
    `SELECT email, name, grade, tenant, manager_email, company_code, vendor_code,
            section_code, cost_center
       FROM employees WHERE LOWER(email) = LOWER($1) LIMIT 1`,
    [email],
  );
  return rows[0] || null;
}

// ── Master data ──────────────────────────────────────────────────────────────

const normalize = (value) => String(value || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
const missingTable = (err) => err && err.code === "42P01";

/** Rows of an optional master-data table; [] when the table doesn't exist. */
async function optionalRows(sql, params) {
  try {
    return (await pool.query(sql, params)).rows;
  } catch (err) {
    if (missingTable(err)) return [];
    throw err;
  }
}

/** The chatbot's match key for a category name (postgres_masterdata._et_key). */
const categoryKey = (name) => String(name || "").trim().toLowerCase().replace(/\s*-\s*/g, "-");

/**
 * The categories a person may file under, resolved exactly as the chatbot
 * does ("inherit global + override"): every global category, with the
 * tenant's own rows replacing, adding or disabling categories by name. So a
 * global category the tenant never copied — "Other", the manual-entry
 * catch-all for local bills — is still offered, as it is in chat.
 *
 * `manualEntry` (no per-tenant column, so inherited from global) marks that
 * catch-all; `aliases` are the bot's expense-type synonyms ("local bill",
 * "water bill", …), used to read category names typed into a spreadsheet.
 */
async function loadCategories(tenant) {
  // to_jsonb(t): manual_entry only exists once the bot's migration has run.
  const [global, gl, own, synonyms] = await Promise.all([
    optionalRows(
      `SELECT t.name, t.normalized_name, t.requires_bill, t.enabled,
              (to_jsonb(t) ->> 'manual_entry') = 'true' AS manual_entry
         FROM expense_types t`,
    ),
    optionalRows(`SELECT expense_type, corporate_gl_code FROM gl_codes`),
    pool.query(
      `SELECT name, normalized, requires_bill, enabled, gl_account
         FROM expense_categories WHERE slug = $1`,
      [tenant],
    ).then((r) => r.rows),
    optionalRows(
      `SELECT input_value, normalized_value FROM synonyms WHERE field = 'expense_type'`,
    ),
  ]);

  const glByName = new Map();
  for (const g of gl) {
    const code = String(g.corporate_gl_code ?? "").trim();
    if (g.expense_type && code) glByName.set(String(g.expense_type).trim().toUpperCase(), code);
  }

  const byKey = new Map();
  for (const r of global) {
    if (!r.name) continue;
    byKey.set(categoryKey(r.name), {
      name: r.name,
      normalized: r.normalized_name || normalize(r.name),
      requiresBill: r.requires_bill !== false,
      glCode: glByName.get(String(r.name).trim().toUpperCase()) || "",
      manualEntry: r.manual_entry === true,
      enabled: r.enabled !== false,
    });
  }
  for (const r of own) {
    if (!r.name) continue;
    const key = categoryKey(r.name);
    const inherited = byKey.get(key);
    byKey.set(key, {
      name: r.name,
      normalized: r.normalized || normalize(r.name),
      requiresBill: r.requires_bill !== false,
      glCode: r.gl_account || inherited?.glCode || "",
      manualEntry: Boolean(inherited?.manualEntry),
      enabled: r.enabled !== false,
    });
  }

  const categories = [...byKey.values()]
    .filter((c) => c.enabled)
    .map(({ enabled, ...c }) => ({ ...c, aliases: [] }))
    // The catch-all goes last, after the categories it catches what's left of.
    .sort((a, b) => Number(a.manualEntry) - Number(b.manualEntry) || a.name.localeCompare(b.name));

  const byName = new Map(categories.map((c) => [c.name.trim().toLowerCase(), c]));
  for (const s of synonyms) {
    const target = byName.get(String(s.normalized_value || "").trim().toLowerCase());
    const alias = String(s.input_value || "").trim().toLowerCase();
    if (target && alias && alias !== target.name.toLowerCase() && !target.aliases.includes(alias)) {
      target.aliases.push(alias);
    }
  }
  return categories;
}

/** Per-category limits for one grade: tenant rows over the global ones. */
async function loadCaps(tenant, grade) {
  const caps = new Map();
  if (!grade) return caps;
  try {
    const { rows } = await pool.query(
      `SELECT normalized_expense_type AS normalized, cap_amount, is_actuals_flag AS is_actuals
         FROM policy_caps WHERE UPPER(grade) = UPPER($1)`,
      [grade],
    );
    for (const r of rows) caps.set(r.normalized, { cap: Number(r.cap_amount) || 0, isActuals: Boolean(r.is_actuals) });
  } catch (err) {
    if (!missingTable(err)) throw err;
  }
  const { rows: own } = await pool.query(
    `SELECT normalized, cap_amount, is_actuals
       FROM tenant_policy_caps WHERE slug = $1 AND UPPER(grade) = UPPER($2)`,
    [tenant, grade],
  );
  for (const r of own) caps.set(r.normalized, { cap: Number(r.cap_amount) || 0, isActuals: Boolean(r.is_actuals) });
  return caps;
}

/** What may be reimbursed: the bill amount, held to the grade's limit unless it pays actuals. */
function claimAmountFor(amount, cap) {
  if (!cap || cap.isActuals) return amount;
  return Math.min(amount, cap.cap);
}

async function approverFor(email) {
  const routed = await resolveApprover(email, null);
  if (routed.error) return { error: routed.error };
  const { rows } = await pool.query(
    `SELECT email, name FROM employees WHERE LOWER(email) = LOWER($1) LIMIT 1`,
    [routed.approver],
  );
  return { email: routed.approver, name: rows[0]?.name || routed.approver };
}

// ── Dates, amounts, bill numbers ─────────────────────────────────────────────

function todayIst() {
  return new Date(Date.now() + IST_OFFSET_MS).toISOString().slice(0, 10);
}

/** April–March, as the chatbot writes it ("2026-2027"). */
function financialYear(isoDate) {
  const [y, m] = isoDate.split("-").map(Number);
  return m >= 4 ? `${y}-${y + 1}` : `${y - 1}-${y}`;
}

function validDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const d = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === value;
}

function parseAmount(value) {
  if (typeof value === "number") return value;
  const text = String(value ?? "").replace(/[₹,\s]/g, "").replace(/^(rs\.?|inr)/i, "");
  return text === "" ? NaN : Number(text);
}

const paise = (n) => Math.round(n * 100);
const rupees = (n) => `₹${n.toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;

/** The chatbot's rule (_sanitize_bill_number): letters, digits, "-" and "/", at most 16. */
function sanitizeBillNumber(value) {
  return String(value || "").replace(/[^A-Za-z0-9\-/]/g, "").slice(0, 16);
}

// Like the chatbot's generated numbers (name prefix + time), but never the same
// twice — a bulk upload asks for many in one second.
let lastBillStamp = 0;
function generateBillNumber(name) {
  const now = Date.now();
  lastBillStamp = now > lastBillStamp ? now : lastBillStamp + 1;
  const prefix = String(name || "").replace(/[^A-Za-z0-9]/g, "").slice(0, 5) || "EXP";
  return `${prefix}${lastBillStamp.toString(36).toUpperCase()}`.slice(0, 16);
}

const text = (value, max) => String(value ?? "").replace(/\s+/g, " ").trim().slice(0, max);

// ── Receipts ─────────────────────────────────────────────────────────────────

async function storeReceipt(email, buffer, originalName, sourceUrl = null) {
  const type = receipts.sniffReceiptType(buffer);
  if (!type) {
    throw new IntakeError(
      422,
      receipts.looksLikeHtml(buffer)
        ? "That link opens a web page, not the file itself. Use a direct link to the image or PDF, shared so anyone with the link can view it."
        : "Only PDF, JPG and PNG files can be attached.",
      { code: "unsupported_type" },
    );
  }
  if (!storage.isConfigured()) throw new IntakeError(503, "Receipt storage is not configured on the server.");

  const fileName = receipts.receiptFileName(originalName, type.ext);
  const path = receipts.receiptObjectPath(email, fileName);
  const blobUrl = await storage.uploadPrivateObject({
    bucket: receipts.RECEIPT_BUCKET,
    path,
    buffer,
    contentType: type.mime,
  });
  const file = {
    blob_url: blobUrl,
    filename: fileName,
    content_type: type.mime,
    size_bytes: buffer.length,
    sha256: receipts.sha256(buffer),
  };
  await pool.query(
    `INSERT INTO expense_receipt_uploads
       (blob_url, uploader_email, sha256, file_name, content_type, size_bytes, source_url)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [file.blob_url, email, file.sha256, file.filename, file.content_type, file.size_bytes, sourceUrl],
  );

  let previewUrl = null;
  try {
    previewUrl = await storage.signObject({ bucket: receipts.RECEIPT_BUCKET, path, expiresIn: PREVIEW_TTL_SECONDS });
  } catch (err) {
    console.warn("[expense-intake] preview signing failed:", err.message);
  }
  return { file, previewUrl };
}

// ── Checking claims ──────────────────────────────────────────────────────────

/**
 * Everything wrong with the claims (errors: must be fixed) and everything an
 * approver should know (warnings: possible duplicates, policy limits), plus
 * the claims ready to write when there are no errors.
 *
 * Error / warning: { claim, item, field?, message } — claim and item are
 * indexes into the request (null for the whole request).
 */
async function checkClaims(auth, body) {
  const source = body?.source === "bulk" ? "bulk" : "form";
  const claimsIn = Array.isArray(body?.claims) ? body.claims : null;
  if (!claimsIn || !claimsIn.length) throw new IntakeError(400, "Add at least one bill.");
  const billCount = claimsIn.reduce((n, c) => n + (Array.isArray(c?.items) ? c.items.length : 0), 0);
  if (billCount > LIMITS.maxBillsPerRequest) {
    throw new IntakeError(400, `At most ${LIMITS.maxBillsPerRequest} bills can be filed at once. Split the sheet and upload the rest separately.`);
  }

  const submitter = await loadSubmitter(auth.email);
  if (!submitter) throw new IntakeError(400, "Your employee record was not found.");

  const [categories, caps, approver] = await Promise.all([
    loadCategories(submitter.tenant),
    loadCaps(submitter.tenant, submitter.grade),
    approverFor(submitter.email),
  ]);
  const byName = new Map();
  for (const c of categories) {
    byName.set(c.name.trim().toLowerCase(), c);
    byName.set(c.normalized, c);
  }

  const errors = [];
  const warnings = [];
  const fail = (claim, item, field, message) => errors.push({ claim, item, field, message });
  // `note` is what the approver sees on the filed claim (null: nothing for them).
  const warn = (claim, item, kind, message, note = null) => warnings.push({ claim, item, kind, message, note });

  if (approver.error) fail(null, null, "approver", approver.error);
  if (!categories.length) fail(null, null, "category", "Your workspace has no expense categories yet. Ask your admin to add some.");

  // The server's own record of every attached file.
  const blobUrls = new Set();
  for (const c of claimsIn) {
    for (const it of Array.isArray(c?.items) ? c.items : []) {
      for (const f of Array.isArray(it?.files) ? it.files : []) {
        if (f && typeof f.blob_url === "string") blobUrls.add(f.blob_url);
      }
    }
  }
  const uploads = new Map();
  if (blobUrls.size) {
    const { rows } = await pool.query(
      `SELECT * FROM expense_receipt_uploads WHERE blob_url = ANY($1)`,
      [[...blobUrls]],
    );
    for (const r of rows) uploads.set(r.blob_url, r);
  }

  const today = todayIst();
  const prepared = [];

  claimsIn.forEach((claimIn, ci) => {
    const itemsIn = Array.isArray(claimIn?.items) ? claimIn.items : [];
    if (!itemsIn.length) fail(ci, null, "items", "This claim has no bills.");
    const items = [];

    itemsIn.forEach((it, ii) => {
      const date = String(it?.date ?? "").trim();
      if (!date) fail(ci, ii, "date", "Enter the bill date.");
      else if (!validDate(date)) fail(ci, ii, "date", "Enter a real date (YYYY-MM-DD).");
      else if (date > today) fail(ci, ii, "date", "The bill date can't be in the future.");
      else if (date < "2000-01-01") fail(ci, ii, "date", "That bill date is too far back.");

      const categoryName = String(it?.category ?? "").trim();
      const category = byName.get(categoryName.toLowerCase()) || byName.get(normalize(categoryName));
      if (!categoryName) fail(ci, ii, "category", "Choose a category.");
      else if (!category) fail(ci, ii, "category", `"${categoryName.slice(0, 60)}" isn't one of your workspace's categories.`);

      const amountRaw = parseAmount(it?.amount);
      const amount = Math.round(amountRaw * 100) / 100;
      if (!Number.isFinite(amountRaw)) fail(ci, ii, "amount", "Enter the amount.");
      else if (amount <= 0) fail(ci, ii, "amount", "The amount must be more than zero.");
      else if (amount > LIMITS.maxAmount) fail(ci, ii, "amount", "That amount is too large for one bill.");

      const description = text(it?.description, LIMITS.maxDescription + 1);
      if (!description) fail(ci, ii, "description", "Say what the expense was for.");
      else if (description.length > LIMITS.maxDescription) {
        fail(ci, ii, "description", `Keep the description under ${LIMITS.maxDescription} characters.`);
      }

      const vendor = text(it?.vendor, LIMITS.maxVendor);
      const typedBillNumber = sanitizeBillNumber(it?.billNumber);

      const filesIn = Array.isArray(it?.files) ? it.files : [];
      const seen = new Set();
      const files = [];
      for (const f of filesIn) {
        const url = typeof f?.blob_url === "string" ? f.blob_url : "";
        if (!url || seen.has(url)) continue;
        seen.add(url);
        const record = uploads.get(url);
        if (!record || !access.sameEmail(record.uploader_email, auth.email)) {
          fail(ci, ii, "files", "One of the attached files wasn't uploaded by you here. Remove it and attach it again.");
          continue;
        }
        files.push({
          blob_url: record.blob_url,
          filename: record.file_name,
          content_type: record.content_type,
          size_bytes: record.size_bytes,
          sha256: record.sha256,
          content: "",
        });
      }
      if (files.length > LIMITS.maxFilesPerBill) {
        fail(ci, ii, "files", `Attach at most ${LIMITS.maxFilesPerBill} files to one bill.`);
      }
      if (category?.requiresBill && !files.length && !filesIn.length) {
        fail(ci, ii, "files", `A receipt is required for ${category.name}.`);
      }

      const cap = category ? caps.get(category.normalized) : null;
      const claimAmount = Number.isFinite(amount) ? claimAmountFor(amount, cap) : 0;
      if (category && Number.isFinite(amount) && amount > 0 && paise(claimAmount) < paise(amount)) {
        warn(
          ci, ii, "over_cap",
          `${rupees(amount)} is over your ${rupees(cap.cap)} limit for ${category.name}; ${rupees(claimAmount)} will be claimed.`,
          `Billed ${rupees(amount)}, over the ${rupees(cap.cap)} grade limit; ${rupees(claimAmount)} claimed.`,
        );
      }

      items.push({ date, category, amount, claimAmount, description, vendor, typedBillNumber, files });
    });

    prepared.push({ title: text(claimIn?.title, LIMITS.maxTitle), items });
  });

  await addDuplicateWarnings(auth.email, prepared, warn);

  return { errors, warnings, prepared, submitter, approver, source };
}

/** Bills already filed — by file content (anyone's) or bill number + amount (the caller's). */
async function addDuplicateWarnings(email, prepared, warn) {
  const hashes = new Map(); // sha256 -> first [claim, item] in this request
  const bills = new Map(); // "BILLNO|paise" -> first [claim, item] in this request
  const wantedHashes = new Set();
  const wantedBills = new Set();

  prepared.forEach((claim, ci) =>
    claim.items.forEach((it, ii) => {
      for (const f of it.files) {
        const first = hashes.get(f.sha256);
        if (first && (first[0] !== ci || first[1] !== ii)) {
          const sameClaim = first[0] === ci;
          warn(
            ci, ii, "duplicate_file",
            `The same receipt file is also attached to ${sameClaim ? `bill ${first[1] + 1}` : "another row"} in this upload.`,
            sameClaim ? `The same receipt is attached to bill ${first[1] + 1} too.` : "The same receipt was filed in another claim at the same time.",
          );
        } else if (!first) hashes.set(f.sha256, [ci, ii]);
        wantedHashes.add(f.sha256);
      }
      if (it.typedBillNumber && Number.isFinite(it.amount)) {
        const key = `${it.typedBillNumber.toUpperCase()}|${paise(it.amount)}`;
        const first = bills.get(key);
        if (first) {
          warn(
            ci, ii, "duplicate_bill",
            `Bill ${it.typedBillNumber} for this amount appears twice in this upload.`,
            `Bill ${it.typedBillNumber} for this amount was filed twice at the same time.`,
          );
        } else bills.set(key, [ci, ii]);
        wantedBills.add(it.typedBillNumber.toUpperCase());
      }
    }),
  );

  const fileHits = new Map(); // sha256 -> { own, title }
  if (wantedHashes.size) {
    const { rows } = await pool.query(
      `SELECT e.submitter_email, e.data->>'ExpenseTitle' AS title, h.hash
         FROM expenses e
         CROSS JOIN LATERAL (
           SELECT e.data->>'ContentSha256' AS hash
           UNION
           SELECT f->>'sha256'
             FROM jsonb_array_elements(CASE WHEN jsonb_typeof(e.data->'ExpenseData') = 'array'
                                            THEN e.data->'ExpenseData' ELSE '[]'::jsonb END) item,
                  jsonb_array_elements(CASE WHEN jsonb_typeof(item->'File') = 'array'
                                            THEN item->'File' ELSE '[]'::jsonb END) f
         ) h
        WHERE h.hash = ANY($1)
          AND COALESCE(e.approval_status, '') NOT ILIKE 'rejected%'`,
      [[...wantedHashes]],
    );
    for (const r of rows) {
      const own = access.sameEmail(r.submitter_email, email);
      // Someone else's claim is named only as "another claim": its title is theirs.
      if (!fileHits.has(r.hash) || own) fileHits.set(r.hash, { own, title: r.title || "" });
    }
  }

  const billHits = new Map(); // "BILLNO|paise" -> title
  if (wantedBills.size) {
    const { rows } = await pool.query(
      `SELECT e.data->>'ExpenseTitle' AS title, UPPER(item->>'BillNumber') AS bill, item->>'InvoiceAmount' AS amount
         FROM expenses e,
              jsonb_array_elements(CASE WHEN jsonb_typeof(e.data->'ExpenseData') = 'array'
                                        THEN e.data->'ExpenseData' ELSE '[]'::jsonb END) item
        WHERE LOWER(e.submitter_email) = LOWER($1)
          AND COALESCE(e.approval_status, '') NOT ILIKE 'rejected%'
          AND UPPER(item->>'BillNumber') = ANY($2)`,
      [email, [...wantedBills]],
    );
    for (const r of rows) {
      const amount = parseAmount(r.amount);
      if (Number.isFinite(amount)) billHits.set(`${r.bill}|${paise(amount)}`, r.title || "");
    }
  }

  prepared.forEach((claim, ci) =>
    claim.items.forEach((it, ii) => {
      for (const f of it.files) {
        const hit = fileHits.get(f.sha256);
        if (!hit) continue;
        const where = hit.title ? ` in "${hit.title}"` : "";
        warn(
          ci, ii, "duplicate_file",
          hit.own ? `You already filed this receipt${where}.` : "This receipt has already been filed in another claim.",
          hit.own ? `Possible duplicate: the submitter already filed this receipt${where}.` : "Possible duplicate: this receipt was already filed by someone else.",
        );
        break;
      }
      if (it.typedBillNumber && Number.isFinite(it.amount)) {
        const key = `${it.typedBillNumber.toUpperCase()}|${paise(it.amount)}`;
        if (billHits.has(key)) {
          const title = billHits.get(key);
          const where = title ? ` in "${title}"` : "";
          warn(
            ci, ii, "duplicate_bill",
            `You already filed bill ${it.typedBillNumber} for this amount${where}.`,
            `Possible duplicate: the submitter already filed bill ${it.typedBillNumber} for this amount${where}.`,
          );
        }
      }
    }),
  );
}

function defaultTitle(items) {
  const names = [...new Set(items.map((it) => it.category.name))];
  if (items.length === 1) return names[0];
  return names.length === 1 ? `${names[0]} (${items.length} bills)` : `Expenses (${items.length} bills)`;
}

/** The expense document, shaped like the chatbot's manual entries. */
function buildPayload(claim, { submitter, approver, source, flags }) {
  const today = todayIst();
  const fy = financialYear(today);
  const ExpenseData = claim.items.map((it) => ({
    ExpenseType: it.category.name,
    CompanyCode: submitter.company_code || "1000",
    PostingDate: today,
    DocumentDate: it.date,
    Currency: "INR",
    BillNumber: it.typedBillNumber || generateBillNumber(submitter.name),
    VendorCode: submitter.vendor_code || "1000",
    VendorName: it.vendor,
    SectionCode: submitter.section_code || "1000",
    Narration: it.description,
    InvoiceAmount: it.amount,
    SelfApprove: false,
    // TaxCode / HSNCode: the chatbot's manual-entry defaults, which SAP posting expects.
    ItemData: {
      GLCode: it.category.glCode,
      TaxCode: "G0",
      CostCenter: submitter.cost_center || "",
      ClaimAmount: it.claimAmount,
      HSNCode: "998221",
      DocumentNo: "",
      FinancialYear: fy,
    },
    ConveyanceDetails: {},
    File: it.files,
  }));
  const dates = claim.items.map((it) => it.date).sort();
  const allFiles = claim.items.flatMap((it) => it.files);
  return {
    ExpenseTitle: claim.title || defaultTitle(claim.items),
    SubmitterEmail: submitter.email,
    SubmitterName: submitter.name || submitter.email.split("@")[0],
    ApproverEmail: approver.email,
    ApprovalStatus: "Pending",
    ExpenseFromDate: dates[0],
    ExpenseToDate: dates[dates.length - 1],
    SoftDelete: "No",
    ExpenseData,
    user_id: submitter.email,
    submission_source: source === "bulk" ? "DashboardBulk" : "Dashboard",
    // Typed in, not machine-read — the same marker the chatbot's manual path sets.
    ManualEntry: true,
    ...(allFiles.length === 1 ? { ContentSha256: allFiles[0].sha256 } : {}),
    ...(flags.length ? { Flags: flags } : {}),
  };
}

function summarize(prepared) {
  return prepared.map((claim) => ({
    title: claim.title || (claim.items.every((it) => it.category) && claim.items.length ? defaultTitle(claim.items) : ""),
    bills: claim.items.length,
    total: claim.items.reduce((s, it) => s + (Number.isFinite(it.amount) ? paise(it.amount) : 0), 0) / 100,
    claimTotal: claim.items.reduce((s, it) => s + paise(it.claimAmount || 0), 0) / 100,
  }));
}

function sendError(res, err, failure) {
  if (err instanceof IntakeError) {
    return res.status(err.status).json({ error: err.message, ...(err.code ? { code: err.code } : {}) });
  }
  console.error(`[expense-intake] ${failure}:`, err);
  return res.status(500).json({ error: `${failure}.` });
}

// ── Routes ───────────────────────────────────────────────────────────────────

router.get("/options", async (req, res) => {
  const auth = caller(req, res);
  if (!auth) return;
  try {
    const submitter = await loadSubmitter(auth.email);
    if (!submitter) return res.status(400).json({ error: "Your employee record was not found." });
    const [categories, caps, approver] = await Promise.all([
      loadCategories(submitter.tenant),
      loadCaps(submitter.tenant, submitter.grade),
      approverFor(submitter.email),
    ]);
    return res.json({
      categories,
      caps: Object.fromEntries(caps),
      grade: submitter.grade || "",
      approver: approver.error ? null : approver,
      approverError: approver.error || null,
      storageReady: storage.isConfigured(),
      limits: {
        maxFileMb: receipts.MAX_RECEIPT_MB,
        maxFilesPerBill: LIMITS.maxFilesPerBill,
        maxBillsPerUpload: LIMITS.maxBillsPerRequest,
        maxDescription: LIMITS.maxDescription,
        acceptedTypes: ACCEPTED_TYPES,
      },
      today: todayIst(),
    });
  } catch (err) {
    return sendError(res, err, "Failed to load the expense form");
  }
});

router.post("/receipts", (req, res) => {
  const auth = caller(req, res);
  if (!auth) return;
  if (limited(res, uploadLimiter, auth.email)) return;
  receiptUpload.single("file")(req, res, async (uploadErr) => {
    if (uploadErr) {
      if (uploadErr.code === "LIMIT_FILE_SIZE") {
        return res.status(413).json({ error: `Files can be at most ${receipts.MAX_RECEIPT_MB} MB.` });
      }
      return res.status(400).json({ error: "Upload one file in the \"file\" field." });
    }
    if (!req.file?.buffer?.length) return res.status(400).json({ error: "No file was uploaded." });
    try {
      return res.status(201).json(await storeReceipt(auth.email, req.file.buffer, req.file.originalname));
    } catch (err) {
      return sendError(res, err, "Failed to store the receipt");
    }
  });
});

router.post("/receipts/from-url", async (req, res) => {
  const auth = caller(req, res);
  if (!auth) return;
  if (limited(res, fetchLimiter, auth.email)) return;
  const url = String(req.body?.url || "").trim();
  if (!url) return res.status(400).json({ error: "Paste the link to the receipt." });
  if (url.length > 2048) return res.status(400).json({ error: "That link is too long." });
  try {
    let fetched;
    try {
      fetched = await fetchRemoteFile(url, { maxBytes: receipts.MAX_RECEIPT_BYTES });
    } catch (err) {
      if (err instanceof RemoteFileError) return res.status(422).json({ error: err.message, code: err.code });
      throw err;
    }
    return res.status(201).json({
      ...(await storeReceipt(auth.email, fetched.buffer, fetched.fileName, url)),
      sourceUrl: url,
    });
  } catch (err) {
    return sendError(res, err, "Failed to fetch the receipt");
  }
});

router.post("/validate", async (req, res) => {
  const auth = caller(req, res);
  if (!auth) return;
  if (limited(res, checkLimiter, auth.email)) return;
  try {
    const { errors, warnings, prepared, approver } = await checkClaims(auth, req.body);
    return res.json({
      ok: errors.length === 0,
      errors,
      warnings,
      claims: summarize(prepared),
      approver: approver.error ? null : approver,
    });
  } catch (err) {
    return sendError(res, err, "Failed to check the expenses");
  }
});

router.post("/submit", async (req, res) => {
  const auth = caller(req, res);
  if (!auth) return;
  if (limited(res, checkLimiter, auth.email)) return;
  try {
    const checked = await checkClaims(auth, req.body);
    const { errors, warnings, prepared, submitter, approver, source } = checked;
    if (errors.length) {
      return res.status(422).json({ error: "Some details need fixing before these can be filed.", errors, warnings });
    }

    const created = [];
    const failed = [];
    for (let ci = 0; ci < prepared.length; ci++) {
      const claim = prepared[ci];
      // What an approver should know rides along on the claim itself.
      const flags = warnings
        .filter((w) => w.claim === ci && w.note)
        .map((w) => (claim.items.length > 1 ? `Bill ${w.item + 1}: ${w.note}` : w.note));
      try {
        const saved = await createExpense(buildPayload(claim, { submitter, approver, source, flags }), {
          comment: source === "bulk" ? "Submitted by bulk upload from the dashboard" : "Submitted from the dashboard",
        });
        const blobUrls = claim.items.flatMap((it) => it.files.map((f) => f.blob_url));
        if (blobUrls.length) {
          await pool
            .query(`UPDATE expense_receipt_uploads SET expense_id = $1 WHERE blob_url = ANY($2)`, [saved.id, blobUrls])
            .catch((err) => console.warn("[expense-intake] could not link receipts:", err.message));
        }
        created.push({ claim: ci, id: saved.id, title: saved.ExpenseTitle, total: saved.TotalAmount });
      } catch (err) {
        console.error(`[expense-intake] claim ${ci} of ${auth.email} failed:`, err);
        failed.push({ claim: ci, error: "Could not save this claim. Try again." });
      }
    }
    console.log(
      `POST /expense-intake/submit ${source} by=${auth.email} created=${created.length} failed=${failed.length}`,
    );
    return res.status(failed.length && !created.length ? 500 : 200).json({ created, failed, warnings, approver });
  } catch (err) {
    return sendError(res, err, "Failed to file the expenses");
  }
});

module.exports = router;
module.exports._test = { sanitizeBillNumber, generateBillNumber, financialYear, validDate, parseAmount, claimAmountFor };
