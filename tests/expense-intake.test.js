// Filing expenses from the dashboard (routes/expenseIntake.js), end to end
// against a real database. A small stand-in for Supabase Storage records what
// the API uploads and signs, so nothing reaches real storage.

const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const http = require("http");
const crypto = require("crypto");
const { SKIP, resetDatabase, seedPeople, startApi, signIn } = require("./support/server");

const PDF = Buffer.from("%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n");
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]);
const GIF = Buffer.from("GIF89a....");
const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
const uniquePdf = (tag) => Buffer.concat([PDF, Buffer.from(`% ${tag} ${crypto.randomUUID()}\n`)]);

function fakeStorage() {
  const objects = new Map(); // "bucket/path" -> { buffer, contentType, upsert }
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const path = new URL(req.url, "http://x").pathname;
    res.setHeader("Content-Type", "application/json");
    let m = /^\/storage\/v1\/object\/sign\/([^/]+)\/(.+)$/.exec(path);
    if (req.method === "POST" && m) {
      const key = `${decodeURIComponent(m[1])}/${decodeURIComponent(m[2])}`;
      if (!objects.has(key)) {
        res.statusCode = 404;
        return res.end(JSON.stringify({ message: "Object not found" }));
      }
      return res.end(JSON.stringify({ signedURL: `/object/sign/${m[1]}/${m[2]}?token=t` }));
    }
    m = /^\/storage\/v1\/object\/([^/]+)\/(.+)$/.exec(path);
    if (req.method === "POST" && m) {
      const key = `${decodeURIComponent(m[1])}/${decodeURIComponent(m[2])}`;
      objects.set(key, { buffer: body, contentType: req.headers["content-type"], upsert: req.headers["x-upsert"] });
      return res.end(JSON.stringify({ Key: key }));
    }
    res.statusCode = 404;
    res.end("{}");
  });
  return { server, objects };
}

describe("filing expenses from the dashboard", { skip: SKIP }, () => {
  let db;
  let api;
  let storage;
  let storageBase;
  const T = {};

  before(async () => {
    db = await resetDatabase();
    await seedPeople(db, [
      ["sa@platform.com", "Super", "super_admin", null],
      ["admin@acme.com", "Acme Admin", "admin", "acme"],
      ["emp@acme.com", "Anaya Khanna", "employee", "acme", "mgr@acme.com", "fin@acme.com"],
      ["other@acme.com", "Other Emp", "employee", "acme", "mgr@acme.com"],
      ["mgr@acme.com", "Acme Mgr", "employee", "acme"],
      ["fin@acme.com", "Acme Fin", "employee", "acme"],
      ["nomgr@acme.com", "No Manager", "employee", "acme"],
      ["emp@beta.com", "Beta Emp", "employee", "beta", "admin@beta.com"],
      ["admin@beta.com", "Beta Admin", "admin", "beta"],
    ]);
    await db.query(
      `UPDATE employees SET grade = 'RL3A', company_code = '2000', vendor_code = 'V77',
              section_code = 'S9', cost_center = 'CC42' WHERE email = 'emp@acme.com'`,
    );
    await db.query(`INSERT INTO tenant_settings (slug, name, plan, status) VALUES
      ('acme','Acme','growth','active'), ('beta','Beta','growth','active')`);

    storage = fakeStorage();
    await new Promise((resolve) => storage.server.listen(0, "127.0.0.1", resolve));
    storageBase = `http://127.0.0.1:${storage.server.address().port}`;

    api = await startApi({ SUPABASE_URL: storageBase, SUPABASE_SERVICE_ROLE_KEY: "test", RECEIPT_MAX_MB: "1" });

    // Created by the API's boot-time schema step, so seeded after it starts.
    await db.query(`
      INSERT INTO expense_categories (slug, name, normalized, requires_bill, enabled, gl_account) VALUES
        ('acme', 'Refreshment Expenses', 'REFRESHMENTEXPENSES', true, true, '40001'),
        ('acme', 'Telephone Reimbursement', 'TELEPHONEREIMBURSEMENT', true, true, '40002'),
        ('acme', 'Two Wheeler Conveyance', 'TWOWHEELERCONVEYANCE', false, true, '40003'),
        ('acme', 'Petrol Expenses', 'PETROLEXPENSES', true, false, '40004')`);
    await db.query(`
      INSERT INTO tenant_policy_caps (slug, normalized, grade, cap_amount, is_actuals, self_approve)
      VALUES ('acme', 'TELEPHONEREIMBURSEMENT', 'RL3A', 1000, false, true)`);

    for (const email of ["sa@platform.com", "emp@acme.com", "other@acme.com", "mgr@acme.com", "nomgr@acme.com", "emp@beta.com"]) {
      T[email] = await signIn(api, email);
    }
  });

  after(async () => {
    await api?.stop();
    await db?.end();
    await new Promise((resolve) => (storage?.server ? storage.server.close(resolve) : resolve()));
  });

  const call = (method, url, token, body) => api.call(method, url, { token, body });

  async function upload(token, buffer, name, type = "application/octet-stream") {
    const form = new FormData();
    form.append("file", new Blob([buffer], { type }), name);
    const response = await fetch(`${api.base}/expense-intake/receipts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: form,
    });
    return { status: response.status, data: await response.json().catch(() => null) };
  }

  async function uploaded(token, buffer, name) {
    const r = await upload(token, buffer, name);
    assert.equal(r.status, 201, JSON.stringify(r.data));
    return r.data.file;
  }

  const expensesOf = async (email) =>
    (await db.query(`SELECT * FROM expenses WHERE submitter_email = $1 ORDER BY id`, [email])).rows;

  test("the form's options come from the caller's own workspace", async () => {
    const emp = await call("GET", "/expense-intake/options", T["emp@acme.com"]);
    assert.equal(emp.status, 200, JSON.stringify(emp.data));
    assert.deepEqual(
      emp.data.categories.map((c) => c.name),
      ["Refreshment Expenses", "Telephone Reimbursement", "Two Wheeler Conveyance"],
      "disabled categories are left out",
    );
    assert.equal(emp.data.categories.find((c) => c.name === "Two Wheeler Conveyance").requiresBill, false);
    assert.deepEqual(emp.data.approver, { email: "mgr@acme.com", name: "Acme Mgr" });
    assert.deepEqual(emp.data.caps.TELEPHONEREIMBURSEMENT, { cap: 1000, isActuals: false });
    assert.equal(emp.data.limits.maxFileMb, 1);
    assert.equal(emp.data.storageReady, true);

    const nomgr = await call("GET", "/expense-intake/options", T["nomgr@acme.com"]);
    assert.equal(nomgr.data.approver, null);
    assert.match(nomgr.data.approverError, /No approver/);

    // No categories of its own and no global tables in this database: an empty list, not an error.
    const beta = await call("GET", "/expense-intake/options", T["emp@beta.com"]);
    assert.equal(beta.status, 200);
    assert.deepEqual(beta.data.categories, []);

    const sa = await call("GET", "/expense-intake/options", T["sa@platform.com"]);
    assert.equal(sa.status, 403, "a super-admin belongs to no workspace");
  });

  test("receipts are checked by content and stored privately in the uploader's folder", async () => {
    const bytes = uniquePdf("store");
    const ok = await upload(T["emp@acme.com"], bytes, "bill.pdf", "application/pdf");
    assert.equal(ok.status, 201, JSON.stringify(ok.data));
    assert.match(ok.data.file.blob_url, /^s3:\/\/expense_receipt\/emp_acme\.com\/\d{8}_\d{6}_[0-9a-f]{10}_bill\.pdf$/);
    assert.equal(ok.data.file.content_type, "application/pdf");
    assert.equal(ok.data.file.sha256, sha(bytes));
    assert.equal(ok.data.file.size_bytes, bytes.length);
    assert.ok(ok.data.previewUrl.startsWith(`${storageBase}/storage/v1/object/sign/expense_receipt/emp_acme.com/`));
    const stored = storage.objects.get(ok.data.file.blob_url.replace("s3://", ""));
    assert.ok(stored && stored.buffer.equals(bytes), "the bytes reached storage");
    assert.equal(stored.contentType, "application/pdf");
    assert.equal(stored.upsert, "false", "an upload never overwrites");

    const renamed = await upload(T["emp@acme.com"], PNG, "scan.pdf", "application/pdf");
    assert.equal(renamed.status, 201);
    assert.equal(renamed.data.file.filename, "scan.png", "named for what the bytes are");
    assert.equal(renamed.data.file.content_type, "image/png");

    const gif = await upload(T["emp@acme.com"], GIF, "anim.gif", "image/gif");
    assert.equal(gif.status, 422);
    assert.match(gif.data.error, /Only PDF, JPG and PNG/);

    const big = await upload(T["emp@acme.com"], Buffer.concat([PDF, Buffer.alloc(1.5 * 1024 * 1024)]), "big.pdf");
    assert.equal(big.status, 413);
    assert.match(big.data.error, /at most 1 MB/);

    const none = await fetch(`${api.base}/expense-intake/receipts`, {
      method: "POST",
      headers: { Authorization: `Bearer ${T["emp@acme.com"]}` },
      body: new FormData(),
    });
    assert.equal(none.status, 400);

    for (const url of ["http://localhost/bill.pdf", "http://127.0.0.1/bill.pdf", `${storageBase}/storage/v1/object/x`, "http://169.254.169.254/latest/meta-data/"]) {
      const r = await call("POST", "/expense-intake/receipts/from-url", T["emp@acme.com"], { url });
      assert.equal(r.status, 422, `${url} → ${r.status}`);
      assert.equal(r.data.code, "blocked_address", url);
    }
    const empty = await call("POST", "/expense-intake/receipts/from-url", T["emp@acme.com"], { url: "" });
    assert.equal(empty.status, 400);
  });

  test("an unfiled receipt opens only for whoever uploaded it", async () => {
    const file = await uploaded(T["emp@acme.com"], uniquePdf("sign"), "sign.pdf");
    const path = encodeURIComponent(file.blob_url);
    assert.equal((await call("GET", `/storage/sign?path=${path}`, T["emp@acme.com"])).status, 200);
    assert.equal((await call("GET", `/storage/sign?path=${path}`, T["other@acme.com"])).status, 403);
    assert.equal((await call("GET", `/storage/sign?path=${path}`, T["mgr@acme.com"])).status, 403);
  });

  test("validate says what must be fixed, bill by bill", async () => {
    const othersFile = await uploaded(T["other@acme.com"], uniquePdf("others"), "theirs.pdf");
    const future = new Date(Date.now() + 3 * 86400000).toISOString().slice(0, 10);
    const r = await call("POST", "/expense-intake/validate", T["emp@acme.com"], {
      claims: [
        {
          items: [
            { date: future, category: "Nope", amount: "-5", description: "" },
            { date: "2026-02-30", category: "Refreshment Expenses", amount: 100, description: "Team tea" },
            { date: "2026-01-10", category: "Refreshment Expenses", amount: 100, description: "Snacks", files: [{ blob_url: othersFile.blob_url }] },
          ],
        },
      ],
    });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.ok, false);
    const has = (item, field, pattern) =>
      assert.ok(
        r.data.errors.some((e) => e.claim === 0 && e.item === item && e.field === field && pattern.test(e.message)),
        `expected ${field} error on bill ${item}: ${JSON.stringify(r.data.errors)}`,
      );
    has(0, "date", /future/);
    has(0, "category", /isn't one of your workspace's categories/);
    has(0, "amount", /more than zero/);
    has(0, "description", /what the expense was for/);
    has(1, "date", /real date/);
    has(1, "files", /receipt is required for Refreshment Expenses/);
    has(2, "files", /wasn't uploaded by you/);

    assert.equal((await call("POST", "/expense-intake/validate", T["emp@acme.com"], { claims: [] })).status, 400);
    const tooMany = await call("POST", "/expense-intake/validate", T["emp@acme.com"], {
      claims: [{ items: Array.from({ length: 201 }, () => ({})) }],
    });
    assert.equal(tooMany.status, 400);
    assert.match(tooMany.data.error, /At most 200 bills/);
  });

  let filedReceipt;
  let filedTitle;

  test("a claim is filed in the chatbot's shape and goes to the manager", async () => {
    filedReceipt = await uploaded(T["emp@acme.com"], uniquePdf("filed"), "ccd.pdf");
    const phoneBill = await uploaded(T["emp@acme.com"], PNG, "phone.png");
    filedTitle = "Client visit";
    const r = await call("POST", "/expense-intake/submit", T["emp@acme.com"], {
      source: "form",
      // None of these may decide who submits, who approves or the status.
      SubmitterEmail: "mgr@acme.com",
      ApproverEmail: "admin@acme.com",
      ApprovalStatus: "Approved",
      claims: [
        {
          title: filedTitle,
          ApproverEmail: "admin@acme.com",
          items: [
            {
              date: "2026-11-02",
              category: "refreshment expenses",
              amount: "₹1,250.50",
              vendor: "Cafe Coffee Day",
              billNumber: "CCD #778/1",
              description: "Coffee with the client",
              files: [{ blob_url: filedReceipt.blob_url, sha256: "0".repeat(64) }],
            },
            { date: "2026-11-05", category: "Telephone Reimbursement", amount: 1500, description: "November phone bill", files: [{ blob_url: phoneBill.blob_url }] },
          ],
        },
      ],
    });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.created.length, 1);
    assert.deepEqual(r.data.failed, []);
    // The notifier formats a copy for its email ("2,750.50"), never the result.
    assert.equal(r.data.created[0].total, 2750.5);
    assert.ok(r.data.warnings.some((w) => w.kind === "over_cap" && w.item === 1));

    const [row] = await expensesOf("emp@acme.com");
    assert.equal(row.id, r.data.created[0].id);
    assert.equal(row.approver_email, "mgr@acme.com");
    assert.equal(row.approval_status, "Pending");
    assert.equal(row.submitter_name, "Anaya Khanna");
    const d = row.data;
    assert.equal(d.ExpenseTitle, filedTitle);
    assert.equal(d.TotalAmount, 2750.5);
    assert.equal(d.submission_source, "Dashboard");
    assert.equal(d.ManualEntry, true);
    assert.equal(d.ExpenseFromDate, "2026-11-02");
    assert.equal(d.ExpenseToDate, "2026-11-05");
    assert.equal(d.ApprovalHistory[0].comments, "Submitted from the dashboard");

    const [coffee, phone] = d.ExpenseData;
    assert.equal(coffee.ExpenseType, "Refreshment Expenses");
    assert.equal(coffee.BillNumber, "CCD778/1");
    assert.equal(coffee.VendorName, "Cafe Coffee Day");
    assert.equal(coffee.Narration, "Coffee with the client");
    assert.equal(coffee.InvoiceAmount, 1250.5);
    assert.equal(coffee.SelfApprove, false);
    assert.equal(coffee.CompanyCode, "2000");
    assert.equal(coffee.VendorCode, "V77");
    assert.equal(coffee.SectionCode, "S9");
    assert.equal(coffee.DocumentDate, "2026-11-02");
    assert.ok(coffee.EMSUniqueId);
    assert.equal(coffee.ItemData.GLCode, "40001");
    assert.equal(coffee.ItemData.CostCenter, "CC42");
    assert.equal(coffee.ItemData.ClaimAmount, 1250.5);
    assert.equal(coffee.File.length, 1);
    assert.equal(coffee.File[0].blob_url, filedReceipt.blob_url);
    assert.equal(coffee.File[0].sha256, filedReceipt.sha256, "the hash is the server's, not the one sent");
    assert.equal(phone.ItemData.ClaimAmount, 1000, "held to the grade limit");
    assert.equal(phone.InvoiceAmount, 1500);
    assert.deepEqual(d.Flags, ["Bill 2: Billed ₹1,500.00, over the ₹1,000.00 grade limit; ₹1,000.00 claimed."]);

    const links = await db.query(`SELECT expense_id FROM expense_receipt_uploads WHERE blob_url = ANY($1)`, [
      [filedReceipt.blob_url, phoneBill.blob_url],
    ]);
    assert.deepEqual(links.rows.map((x) => x.expense_id), [row.id, row.id]);

    // Filed: the approver can open the receipt now; another workspace still can't.
    const path = encodeURIComponent(filedReceipt.blob_url);
    assert.equal((await call("GET", `/storage/sign?path=${path}`, T["mgr@acme.com"])).status, 200);
    assert.equal((await call("GET", `/storage/sign?path=${path}`, T["emp@beta.com"])).status, 403);
  });

  test("a bulk upload files many claims at once, each with its own id and bill number", async () => {
    const before = (await expensesOf("emp@acme.com")).length;
    const r = await call("POST", "/expense-intake/submit", T["emp@acme.com"], {
      source: "bulk",
      claims: Array.from({ length: 6 }, (_, i) => ({
        items: [{ date: "2026-11-1" + i, category: "Two Wheeler Conveyance", amount: 120 + i, description: `Site visit ${i + 1}` }],
      })),
    });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.created.length, 6);
    const rows = (await expensesOf("emp@acme.com")).slice(before);
    assert.equal(rows.length, 6);
    assert.equal(new Set(rows.map((x) => x.id)).size, 6, "ids never collide");
    const billNumbers = rows.map((x) => x.data.ExpenseData[0].BillNumber);
    assert.equal(new Set(billNumbers).size, 6, "generated bill numbers never collide");
    for (const n of billNumbers) assert.match(n, /^Anaya[A-Z0-9]{1,11}$/);
    for (const x of rows) {
      assert.equal(x.data.submission_source, "DashboardBulk");
      assert.equal(x.data.ExpenseTitle, "Two Wheeler Conveyance");
      assert.equal(x.data.ApprovalHistory[0].comments, "Submitted by bulk upload from the dashboard");
    }
  });

  test("bills already filed are flagged, without naming someone else's claim", async () => {
    const again = await call("POST", "/expense-intake/validate", T["emp@acme.com"], {
      claims: [{ items: [{ date: "2026-11-02", category: "Refreshment Expenses", amount: 99, description: "Again", files: [{ blob_url: filedReceipt.blob_url }] }] }],
    });
    assert.equal(again.data.ok, true);
    assert.ok(
      again.data.warnings.some((w) => w.kind === "duplicate_file" && w.message === `You already filed this receipt in "${filedTitle}".`),
      JSON.stringify(again.data.warnings),
    );

    const fresh = await uploaded(T["emp@acme.com"], uniquePdf("fresh"), "fresh.pdf");
    const sameBill = await call("POST", "/expense-intake/validate", T["emp@acme.com"], {
      claims: [{ items: [{ date: "2026-11-02", category: "Refreshment Expenses", amount: 1250.5, billNumber: "ccd778/1", description: "Same bill", files: [{ blob_url: fresh.blob_url }] }] }],
    });
    assert.ok(sameBill.data.warnings.some((w) => w.kind === "duplicate_bill"), JSON.stringify(sameBill.data.warnings));

    // Someone else filing the very same file: warned, but not told whose claim it is.
    const copy = storage.objects.get(filedReceipt.blob_url.replace("s3://", "")).buffer;
    const theirCopy = await uploaded(T["other@acme.com"], copy, "copy.pdf");
    const theirs = await call("POST", "/expense-intake/validate", T["other@acme.com"], {
      claims: [{ items: [{ date: "2026-11-02", category: "Refreshment Expenses", amount: 10, description: "Mine?", files: [{ blob_url: theirCopy.blob_url }] }] }],
    });
    const warning = theirs.data.warnings.find((w) => w.kind === "duplicate_file");
    assert.equal(warning?.message, "This receipt has already been filed in another claim.");
    assert.doesNotMatch(JSON.stringify(theirs.data), new RegExp(filedTitle));

    // Filed anyway, the approver is told.
    const filed = await call("POST", "/expense-intake/submit", T["other@acme.com"], {
      claims: [{ items: [{ date: "2026-11-02", category: "Refreshment Expenses", amount: 10, description: "Mine?", files: [{ blob_url: theirCopy.blob_url }] }] }],
    });
    assert.equal(filed.status, 200);
    const [row] = await expensesOf("other@acme.com");
    assert.deepEqual(row.data.Flags, ["Possible duplicate: this receipt was already filed by someone else."]);
  });

  test("with no manager on record nothing is filed", async () => {
    const r = await call("POST", "/expense-intake/submit", T["nomgr@acme.com"], {
      claims: [{ items: [{ date: "2026-11-02", category: "Two Wheeler Conveyance", amount: 50, description: "Bus" }] }],
    });
    assert.equal(r.status, 422);
    assert.ok(r.data.errors.some((e) => e.field === "approver" && /No approver/.test(e.message)));
    assert.equal((await expensesOf("nomgr@acme.com")).length, 0);
  });

  test("categories are the global set with the workspace's own rows over it, as in chat", async () => {
    // The chatbot's global master-data tables (bot-backend-source pg_common / add_manual_other_category.py).
    await db.query(`
      CREATE TABLE expense_types (name TEXT PRIMARY KEY, normalized_name TEXT, requires_bill BOOLEAN,
        excluded_from_auto_approve BOOLEAN, enabled BOOLEAN, manual_entry BOOLEAN NOT NULL DEFAULT FALSE);
      CREATE TABLE gl_codes (expense_type TEXT, normalized_expense_type TEXT, corporate_gl_code TEXT);
      CREATE TABLE synonyms (field TEXT, input_value TEXT, normalized_value TEXT);
      INSERT INTO expense_types VALUES
        ('Other', 'OTHER', false, true, true, true),
        ('Business Promotion', 'BUSINESSPROMOTION', true, false, true, false),
        ('Refreshment Expenses', 'REFRESHMENTEXPENSES', true, false, true, false),
        ('Petrol Expenses', 'PETROLEXPENSES', true, false, true, false),
        ('Retired Category', 'RETIREDCATEGORY', true, false, false, false);
      INSERT INTO gl_codes VALUES ('Other', 'OTHER', NULL), ('Business Promotion', 'BUSINESSPROMOTION', '40203005'),
        ('Refreshment Expenses', 'REFRESHMENTEXPENSES', '49999');
      INSERT INTO synonyms VALUES ('expense_type', 'local bill', 'Other'), ('expense_type', 'Water Bill', 'Other'),
        ('expense_type', 'other', 'Other'), ('expense_type', 'ghost', 'No Such Category'), ('vendor', 'ccd', 'Cafe Coffee Day');`);
    try {
      const acme = (await call("GET", "/expense-intake/options", T["emp@acme.com"])).data.categories;
      assert.deepEqual(
        acme.map((c) => c.name),
        ["Business Promotion", "Refreshment Expenses", "Telephone Reimbursement", "Two Wheeler Conveyance", "Other"],
        "global-only categories are added, the workspace's disabled Petrol hides the global one, the catch-all goes last",
      );
      const byName = Object.fromEntries(acme.map((c) => [c.name, c]));
      assert.equal(byName.Other.manualEntry, true);
      assert.equal(byName.Other.requiresBill, false);
      assert.deepEqual(byName.Other.aliases, ["local bill", "water bill"]);
      assert.equal(byName["Business Promotion"].glCode, "40203005", "inherited from the global GL codes");
      assert.equal(byName["Refreshment Expenses"].glCode, "40001", "the workspace's own GL code wins");

      // A workspace with no rows of its own gets the global set.
      const beta = (await call("GET", "/expense-intake/options", T["emp@beta.com"])).data.categories;
      assert.deepEqual(beta.map((c) => c.name), ["Business Promotion", "Petrol Expenses", "Refreshment Expenses", "Other"]);

      // A local bill is filed under "Other", with or without a picture of it.
      const r = await call("POST", "/expense-intake/submit", T["other@acme.com"], {
        claims: [{ items: [{ date: "2026-11-20", category: "other", amount: 340, vendor: "Jal Board", description: "Office water bill" }] }],
      });
      assert.equal(r.status, 200, JSON.stringify(r.data));
      const row = (await expensesOf("other@acme.com")).find((x) => x.id === r.data.created[0].id);
      assert.equal(row.data.ExpenseData[0].ExpenseType, "Other");
      assert.equal(row.data.ExpenseData[0].ItemData.GLCode, "", "no GL code until finance assigns one, as in chat");
      assert.equal(row.data.ExpenseTitle, "Other");

      // Databases the bot's manual-entry migration hasn't reached yet still load.
      await db.query(`ALTER TABLE expense_types DROP COLUMN manual_entry`);
      const older = (await call("GET", "/expense-intake/options", T["emp@acme.com"])).data.categories;
      assert.equal(older.find((c) => c.name === "Other").manualEntry, false);
    } finally {
      await db.query(`DROP TABLE IF EXISTS expense_types, gl_codes, synonyms`);
    }
  });
});
