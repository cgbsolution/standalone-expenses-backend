const express = require("express");
const { v4: uuidv4 } = require("uuid");
const pool = require("../dbClient");
const { safeNotify, pickEventForStatusChange, recordInAppNotification } = require("../notifier");
const access = require("../middleware/auth");

const router = express.Router();

// A new expense is either parked as a draft or sent for approval — never born approved.
function initialStatus(requested) {
  return /^draft$/i.test(String(requested || "").trim()) ? "Draft" : "Pending";
}

// Who approves a new expense: the submitter's manager on record. Only when no
// manager is on record does the client's choice count, and then it must be
// someone else in the submitter's tenant.
async function resolveApprover(submitterEmail, requested) {
  const submitter = await pool.query(
    `SELECT manager_email, tenant FROM employees WHERE LOWER(email) = LOWER($1) LIMIT 1`,
    [submitterEmail],
  );
  const row = submitter.rows[0];
  if (!row) return { error: "Your employee record was not found." };
  if (row.manager_email && !access.sameEmail(row.manager_email, submitterEmail)) {
    return { approver: row.manager_email };
  }
  if (!requested || access.sameEmail(requested, submitterEmail)) {
    return { error: "No approver is set for you. Ask your admin to set your manager." };
  }
  const approver = await access.employeeByEmail(requested);
  if (!approver || approver.tenant !== row.tenant) {
    return { error: "The approver must be someone in your organisation." };
  }
  return { approver: approver.email };
}

// Fields that live in flat columns. Anything else in the incoming JSON gets
// stuffed into the `data` JSONB column. Keep this list in sync with the
// expenses schema (id, user_id, unique_key, approver_email, submitter_email,
// submitter_name, approval_status, created_at, updated_at, data).
const FLAT_FIELDS = new Set([
  "id",
  "ApproverEmail",
  "SubmitterEmail",
  "SubmitterName",
  "ApprovalStatus",
  "ExpenseId",
]);

function enrichInvoice(inv) {
  return {
    ...inv,
    EMSUniqueId: inv.EMSUniqueId || uuidv4(),
    PostingDate: inv.PostingDate || new Date().toISOString().split("T")[0],
    DocumentDate: inv.DocumentDate || new Date().toISOString().split("T")[0],
    SelfApprove: inv.SelfApprove || false,
  };
}

function splitForInsert(payload, id) {
  const flat = {
    id,
    user_id: payload.SubmitterEmail || "",
    unique_key: payload.ExpenseId || id,
    approver_email: payload.ApproverEmail || null,
    submitter_email: payload.SubmitterEmail || null,
    submitter_name: payload.SubmitterName || "",
    approval_status: payload.ApprovalStatus || "Pending",
  };

  const data = {};
  for (const [k, v] of Object.entries(payload)) {
    if (FLAT_FIELDS.has(k)) continue;
    data[k] = v;
  }
  return { flat, data };
}

// List queries select through this so every row carries its submitter's finance
// person — the one who may record payment — and clients can show that action
// to them alone. Use as `${EXPENSES_WITH_FINANCE} WHERE e.… ORDER BY e.…`.
const EXPENSES_WITH_FINANCE = `
  SELECT e.*, fin.finance_manager_email AS submitter_finance_email
    FROM expenses e
    LEFT JOIN LATERAL (
      SELECT finance_manager_email FROM employees
       WHERE LOWER(email) = LOWER(e.submitter_email)
       LIMIT 1
    ) fin ON true`;

// Reconstruct the API response shape clients expect (top-level camelCase fields).
function rowToShape(row) {
  if (!row) return null;
  return {
    id: row.id,
    ...row.data,
    ApproverEmail: row.approver_email,
    SubmitterEmail: row.submitter_email,
    SubmitterName: row.submitter_name,
    ApprovalStatus: row.approval_status,
    ExpenseId: row.unique_key,
    SubmissionDate: row.data?.SubmissionDate || row.created_at,
    // Always present so clients can branch without an undefined check. Only
    // ever leaves "Unpaid" via POST /master-expense/:id/payment.
    PaymentStatus: row.data?.PaymentStatus || "Unpaid",
    // Only on rows read through EXPENSES_WITH_FINANCE: the submitter's finance
    // person, the only one who may record payment ("" when none is set).
    ...("submitter_finance_email" in row
      ? { PaymentOwnerEmail: row.submitter_finance_email || "" }
      : {}),
    _ts: Math.floor(new Date(row.updated_at || row.created_at).getTime() / 1000),
  };
}

// Expense ids are millisecond timestamps (clients sort and display them). A bulk
// upload files several claims inside one millisecond, so never hand out the same
// one twice in this process.
let lastExpenseId = 0;
function nextExpenseId() {
  const now = Date.now();
  lastExpenseId = now > lastExpenseId ? now : lastExpenseId + 1;
  return String(lastExpenseId);
}

/**
 * Write a new expense: its lines enriched, its total, its first history entry,
 * then tell the approver. The caller has already decided who submits it and who
 * approves it (the API from the signed-in person; AskMira from its signed actor).
 */
async function createExpense(
  payload,
  { comment = "Expense submitted and parked successfully", notifyDrafts = true } = {}
) {
  const { SubmitterEmail, ApproverEmail, ApprovalStatus } = payload;
  const enrichedData = (payload.ExpenseData || []).map(enrichInvoice);
  // Summed in paise: a float sum of 2838.60 + 4609.29 + 46.11 is 7493.999…
  const totalAmount =
    enrichedData.reduce((sum, inv) => sum + Math.round((Number(inv.InvoiceAmount) || 0) * 100), 0) / 100;

  const id = nextExpenseId();
  const submissionDate = new Date().toISOString();

  const enrichedPayload = {
    ...payload,
    SubmitterEmail,
    ApproverEmail,
    ApprovalStatus: initialStatus(ApprovalStatus),
    ExpenseData: enrichedData,
    SubmissionDate: submissionDate,
    TotalAmount: totalAmount,
    ApprovalHistory: [
      {
        at: submissionDate,
        by: SubmitterEmail,
        from: "Start",
        to: initialStatus(ApprovalStatus),
        comments: comment,
      },
    ],
  };

  const { flat, data } = splitForInsert(enrichedPayload, id);

  const { rows } = await pool.query(
    `INSERT INTO expenses
       (id, user_id, unique_key, approver_email, submitter_email, submitter_name,
        approval_status, data, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), NOW())
     RETURNING *`,
    [
      flat.id,
      flat.user_id,
      flat.unique_key,
      flat.approver_email,
      flat.submitter_email,
      flat.submitter_name,
      flat.approval_status,
      data,
    ]
  );

  const saved = rowToShape(rows[0]);
  console.log(`POST /master-expense saved id=${saved.id} from=${SubmitterEmail} approver=${ApproverEmail}`);

  // The API has always told the approver, draft or not; AskMira tells them only once it is sent.
  if (notifyDrafts || saved.ApprovalStatus === "Pending") {
    setImmediate(() =>
      safeNotify("expense.submitted", {
        expense: saved,
        recipient: saved.ApproverEmail,
      })
    );
  }
  return saved;
}

/**
 * @swagger
 * tags:
 *   name: MasterExpense
 *   description: APIs for managing master expenses
 */

/**
 * @swagger
 * /master-expense:
 *   post:
 *     summary: Submit a new master expense with invoices
 *     tags: [MasterExpense]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required:
 *               - ExpenseTitle
 *               - ApproverEmail
 *               - SubmitterEmail
 *               - ApprovalStatus
 *               - ExpenseData
 *             properties:
 *               ExpenseTitle: { type: string }
 *               ExpenseId: { type: string }
 *               ApproverEmail: { type: string }
 *               SubmitterEmail: { type: string }
 *               SubmitterName: { type: string }
 *               ApprovalStatus: { type: string }
 *               ExpenseData:
 *                 type: array
 *                 items: { type: object }
 *     responses:
 *       200: { description: Created }
 *       400: { description: Invalid request payload }
 *       500: { description: Failed to submit master expense }
 */
router.post("/", async (req, res) => {
  try {
    const { ExpenseTitle, ApprovalStatus, ExpenseData } = req.body;
    let { ApproverEmail, SubmitterEmail } = req.body;

    if (!ExpenseTitle || !ApproverEmail || !SubmitterEmail || !ApprovalStatus || !Array.isArray(ExpenseData)) {
      return res.status(400).json({ error: "Invalid request payload" });
    }

    if (req.auth) {
      if (!access.sameEmail(SubmitterEmail, req.auth.email)) {
        return access.deny(res, "You can only submit your own expenses.");
      }
      SubmitterEmail = req.auth.email;
      const routed = await resolveApprover(SubmitterEmail, ApproverEmail);
      if (routed.error) return res.status(400).json({ error: routed.error });
      ApproverEmail = routed.approver;
    }

    const saved = await createExpense({ ...req.body, SubmitterEmail, ApproverEmail, ApprovalStatus });
    return res.status(200).json(saved);
  } catch (error) {
    console.error("Error submitting master expense:", error);
    return res.status(500).json({ error: "Failed to submit master expense." });
  }
});

/**
 * @swagger
 * /master-expense:
 *   get:
 *     summary: Get master expenses by submitter email
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: query
 *         name: email
 *         required: true
 *         schema: { type: string }
 *       - in: query
 *         name: approvalStatus
 *         schema: { type: string, example: "Approved, Draft, Pending, All" }
 *     responses:
 *       200: { description: List of master expenses }
 *       400: { description: Email is required }
 *       500: { description: Failed to fetch expenses }
 */
router.get("/", async (req, res) => {
  const { email, approvalStatus } = req.query;
  if (!email) return res.status(400).json({ error: "Email is required" });

  try {
    if (!(await access.canActFor(req, email))) return access.deny(res);
    let result;
    if (!approvalStatus || approvalStatus === "All") {
      result = await pool.query(
        `${EXPENSES_WITH_FINANCE}
         WHERE e.submitter_email = $1
         ORDER BY e.created_at DESC`,
        [email]
      );
    } else {
      result = await pool.query(
        `${EXPENSES_WITH_FINANCE}
         WHERE e.submitter_email = $1 AND e.approval_status = $2
         ORDER BY e.created_at DESC`,
        [email, approvalStatus]
      );
    }
    return res.json(result.rows.map(rowToShape));
  } catch (error) {
    console.error("Error fetching expenses:", error);
    return res.status(500).json({ error: "Failed to fetch expenses." });
  }
});

/**
 * @swagger
 * /master-expense/approver:
 *   get:
 *     summary: Get master expenses where user is approver
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: query
 *         name: email
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: List of approver's expenses }
 *       400: { description: Email is required }
 *       500: { description: Failed to fetch expenses }
 */
router.get("/approver", async (req, res) => {
  const { email } = req.query;
  if (!email) return res.status(400).json({ error: "Email is required" });

  try {
    if (!(await access.canActFor(req, email))) return access.deny(res);
    const { rows } = await pool.query(
      `${EXPENSES_WITH_FINANCE}
       WHERE e.approver_email = $1
       ORDER BY e.created_at DESC`,
      [email]
    );
    return res.json(rows.map(rowToShape));
  } catch (error) {
    console.error("Error fetching approver expenses:", error);
    return res.status(500).json({ error: "Failed to fetch expenses." });
  }
});

/**
 * @swagger
 * /master-expense/tenant:
 *   get:
 *     summary: All expenses belonging to a tenant (tenant-admin overview)
 *     description: Every expense whose submitter OR approver is an employee of the tenant.
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: query
 *         name: slug
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: List of the tenant's expenses }
 *       400: { description: slug is required }
 *       500: { description: Failed to fetch expenses }
 */
router.get("/tenant", async (req, res) => {
  const { slug } = req.query;
  if (!slug) return res.status(400).json({ error: "slug is required" });
  if (!access.canAdminTenant(req, slug)) return access.deny(res);

  try {
    const { rows } = await pool.query(
      `${EXPENSES_WITH_FINANCE}
        WHERE EXISTS (
          SELECT 1 FROM employees emp
           WHERE emp.tenant = $1
             AND (LOWER(emp.email) = LOWER(e.submitter_email)
                  OR LOWER(emp.email) = LOWER(e.approver_email))
        )
        ORDER BY e.created_at DESC`,
      [slug]
    );
    return res.json(rows.map(rowToShape));
  } catch (error) {
    console.error("Error fetching tenant expenses:", error);
    return res.status(500).json({ error: "Failed to fetch tenant expenses." });
  }
});

/**
 * @swagger
 * /master-expense/all:
 *   get:
 *     summary: Get every master expense (team-wide admin view), newest first
 *     description: |
 *       Returns all expenses regardless of submitter/approver. Intended for the
 *       admin dashboard "Expenses" page. Note: expenses are not tenant-scoped in
 *       the schema, so this returns everything — suitable for a single-company
 *       deployment.
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: query
 *         name: status
 *         schema: { type: string, enum: [All, Pending, Approved, Rejected, Draft] }
 *       - in: query
 *         name: limit
 *         schema: { type: integer, default: 500 }
 *     responses:
 *       200: { description: List of all master expenses }
 *       500: { description: Failed to fetch expenses }
 */
router.get("/all", async (req, res) => {
  if (!access.requireSuper(req)) return access.deny(res);
  const { status, limit } = req.query;
  const lim = Math.min(Math.max(Number(limit) || 500, 1), 2000);
  try {
    let result;
    if (status && status !== "All") {
      result = await pool.query(
        `${EXPENSES_WITH_FINANCE}
         WHERE e.approval_status = $1
         ORDER BY e.created_at DESC
         LIMIT $2`,
        [status, lim]
      );
    } else {
      result = await pool.query(
        `${EXPENSES_WITH_FINANCE}
         ORDER BY e.created_at DESC
         LIMIT $1`,
        [lim]
      );
    }
    return res.json(result.rows.map(rowToShape));
  } catch (error) {
    console.error("Error fetching all expenses:", error);
    return res.status(500).json({ error: "Failed to fetch expenses." });
  }
});

/**
 * @swagger
 * /master-expense/counts:
 *   get:
 *     summary: Get counts of expenses by status (All, Approved, Rejected, Pending, Draft)
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: query
 *         name: email
 *         required: true
 *         schema: { type: string }
 *       - in: query
 *         name: role
 *         schema: { type: string, enum: [submitter, approver], default: submitter }
 *     responses:
 *       200: { description: Count summary }
 *       400: { description: Email is required }
 *       500: { description: Failed to fetch counts }
 */
router.get("/counts", async (req, res) => {
  const { email, role = "submitter" } = req.query;
  if (!email) return res.status(400).json({ error: "Email is required" });

  try {
    if (!(await access.canActFor(req, email))) return access.deny(res);
    const column = role === "approver" ? "approver_email" : "submitter_email";
    const { rows } = await pool.query(
      `SELECT approval_status AS status, COUNT(*)::int AS count
       FROM expenses
       WHERE ${column} = $1
       GROUP BY approval_status`,
      [email]
    );

    const map = rows.reduce((acc, row) => {
      acc[String(row.status || "")] = Number(row.count) || 0;
      return acc;
    }, {});

    return res.json({
      all: Object.values(map).reduce((s, n) => s + n, 0),
      approved: map["Approved"] || 0,
      rejected: map["Rejected"] || 0,
      pending: map["Pending"] || 0,
      draft: map["Draft"] || 0,
    });
  } catch (error) {
    console.error("Error fetching counts:", error);
    return res.status(500).json({ error: "Failed to fetch counts." });
  }
});

/**
 * @swagger
 * /master-expense/non-self-approve:
 *   get:
 *     summary: Get pending master expenses containing non-self-approved invoices
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: query
 *         name: email
 *         required: true
 *         schema: { type: string }
 *     responses:
 *       200: { description: List of expenses }
 *       400: { description: Email is required }
 *       500: { description: Failed to fetch expenses }
 */
router.get("/non-self-approve", async (req, res) => {
  const { email } = req.query;
  if (!email) return res.status(400).json({ error: "Email is required" });

  try {
    if (!(await access.canActFor(req, email))) return access.deny(res);
    const { rows } = await pool.query(
      `${EXPENSES_WITH_FINANCE}
       WHERE e.approver_email = $1
         AND e.approval_status = 'Pending'
         AND EXISTS (
           SELECT 1 FROM jsonb_array_elements(COALESCE(e.data->'ExpenseData', '[]'::jsonb)) AS item
           WHERE COALESCE((item->>'SelfApprove')::boolean, false) = false
         )
       ORDER BY e.created_at DESC`,
      [email]
    );
    return res.json(rows.map(rowToShape));
  } catch (error) {
    console.error("Error fetching non-self-approved expenses:", error);
    return res.status(500).json({ error: "Failed to fetch expenses." });
  }
});

// Look up the submitter's finance manager email from the employees table.
// Returns "" if no row (and logs a warning — finance approval can't proceed
// for an unknown submitter, which is fine: the manager-approval step still works).
async function lookupFinanceManagerEmail(submitterEmail) {
  if (!submitterEmail) return "";
  try {
    const { rows } = await pool.query(
      `SELECT finance_manager_email FROM employees WHERE LOWER(email) = LOWER($1) LIMIT 1`,
      [submitterEmail]
    );
    return rows[0]?.finance_manager_email || "";
  } catch (e) {
    console.warn("lookupFinanceManagerEmail failed:", e.message);
    return "";
  }
}

/*
 * Two-level approval workflow:
 *
 *   submit            → row written with approver_email = submitter.manager_email,
 *                       approval_status = 'Pending'
 *
 *   manager approves  → if submitter.finance_manager_email exists AND differs from
 *                       the current approver, move approver_email to that finance
 *                       manager and KEEP approval_status = 'Pending'. The expense
 *                       now appears in the finance manager's queue.
 *
 *   finance approves  → approval_status = 'Approved'. Final.
 *
 *   reject (any level)→ approval_status = 'Rejected'. Final.
 *
 *   SAP integration is intentionally NOT called — removed by request.
 */
async function updateStatus(id, body, { expectApprover = null } = {}) {
  const { ApprovalStatus, UpdatedBy, Comments, RejectionReason } = body || {};
  if (!ApprovalStatus) {
    const err = new Error("ApprovalStatus is required");
    err.status = 400;
    throw err;
  }

  const { rows: existingRows } = await pool.query(
    `SELECT * FROM expenses WHERE id = $1`,
    [id]
  );
  if (!existingRows.length) {
    const err = new Error("Expense not found");
    err.status = 404;
    throw err;
  }

  const existingRow = existingRows[0];
  const oldStatus = existingRow.approval_status || "Pending";
  const submitterEmail = existingRow.submitter_email || "";
  const currentApprover = (existingRow.approver_email || "").toLowerCase();
  const now = new Date().toISOString();

  // Decide the new flat-column state based on the workflow stage.
  let newApprovalStatus = ApprovalStatus;
  let newApproverEmail = existingRow.approver_email; // unchanged by default
  let actionLabel = "Status Update";
  let routeNote = "";

  if (ApprovalStatus === "Approved") {
    const financeManagerEmail = await lookupFinanceManagerEmail(submitterEmail);
    const isFinanceLevel =
      !financeManagerEmail || financeManagerEmail.toLowerCase() === currentApprover;

    if (isFinanceLevel) {
      // Finance manager (or there is none configured): finalise.
      newApprovalStatus = "Approved";
      newApproverEmail = existingRow.approver_email;
      actionLabel = "Approved by Finance";
      routeNote = "Approved by Finance Manager. Expense finalised.";
    } else {
      // Manager approved → forward to finance manager. Stay 'Pending'.
      newApprovalStatus = "Pending";
      newApproverEmail = financeManagerEmail;
      actionLabel = "Forwarded to Finance";
      routeNote = `Approved by Manager. Forwarded to Finance (${financeManagerEmail}).`;
    }
  } else if (ApprovalStatus === "Rejected") {
    actionLabel = "Rejected";
  }

  const historyEntry = {
    at: now,
    by: UpdatedBy || existingRow.approver_email || "Unknown",
    from: oldStatus,
    to: newApprovalStatus,
    comments: Comments || routeNote || actionLabel,
    action_status: actionLabel,
  };

  // Keep the system routing note even when the approver typed their own comment,
  // so "Approved by Manager. Forwarded to Finance (...)" isn't lost.
  if (routeNote && Comments) historyEntry.note = routeNote;

  const newDataPatches = { LastActionAt: now };

  if (ApprovalStatus === "Approved" && newApprovalStatus === "Approved") {
    newDataPatches.ApprovedAt = now;
  }
  if (ApprovalStatus === "Rejected") {
    historyEntry.reason = RejectionReason || "No reason provided";
    if (!Comments) {
      historyEntry.comments = `Rejected by ${historyEntry.by}. ${historyEntry.reason}`;
    }
    newDataPatches.RejectionInfo = {
      Reason: historyEntry.reason,
      Comments: historyEntry.comments,
      RejectedAt: now,
      RejectedBy: historyEntry.by,
    };
  }

  const mergedData = {
    ...existingRow.data,
    ...newDataPatches,
    ApprovalHistory: [
      ...(Array.isArray(existingRow.data?.ApprovalHistory) ? existingRow.data.ApprovalHistory : []),
      historyEntry,
    ],
  };

  // With expectApprover (a decision from AskMira), it lands only if the claim is still
  // pending with that approver as it was read: two decisions at once can't both count.
  const guarded = Boolean(expectApprover);
  const { rows: updatedRows } = await pool.query(
    `UPDATE expenses
       SET approval_status = $1,
           approver_email  = $2,
           data            = $3,
           updated_at      = NOW()
     WHERE id = $4
       ${guarded ? "AND LOWER(COALESCE(approver_email, '')) = LOWER($5) AND approval_status IS NOT DISTINCT FROM $6" : ""}
     RETURNING *`,
    guarded
      ? [newApprovalStatus, newApproverEmail, mergedData, id, expectApprover, existingRow.approval_status]
      : [newApprovalStatus, newApproverEmail, mergedData, id]
  );
  if (!updatedRows.length) {
    const err = new Error("This claim was decided meanwhile. Look it up again.");
    err.status = 409;
    throw err;
  }

  const updated = rowToShape(updatedRows[0]);
  console.log(
    `PUT /master-expense/${id} status ${oldStatus} -> ${newApprovalStatus} ` +
    `approver ${currentApprover || "(none)"} -> ${(newApproverEmail || "").toLowerCase()} ` +
    `by=${UpdatedBy || existingRow.approver_email}`
  );

  // Notifications:
  //   - Manager just approved (forwarding to finance): notify the finance manager
  //     using the "expense.submitted" template (it reads as "new approval request"),
  //     AND tell the submitter their expense cleared the manager stage (in-app).
  //   - Finance approved (finalised): notify the submitter via "expense.approved".
  //   - Rejected: notify the submitter via "expense.rejected".
  if (ApprovalStatus === "Approved" && newApprovalStatus === "Pending" && newApproverEmail) {
    setImmediate(() => {
      safeNotify("expense.submitted", { expense: updated, recipient: newApproverEmail });
      if (submitterEmail) {
        recordInAppNotification("expense.forwarded", { expense: updated, recipient: submitterEmail });
      }
    });
  } else {
    const ev = pickEventForStatusChange(oldStatus, newApprovalStatus, updated);
    if (ev) {
      setImmediate(() => safeNotify(ev.type, ev.ctx));
    }
  }

  return updated;
}

/**
 * @swagger
 * /master-expense/{id}:
 *   put:
 *     summary: Update the status of a master expense
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema: { type: string }
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [ApprovalStatus]
 *             properties:
 *               ApprovalStatus: { type: string }
 *               UpdatedBy: { type: string, description: Email of the approver taking the action }
 *               Comments: { type: string, description: Optional approver comment, stored in ApprovalHistory }
 *               RejectionReason: { type: string, description: Reason code, only used when rejecting }
 *     responses:
 *       200: { description: Status updated successfully }
 *       400: { description: ApprovalStatus is required }
 *       404: { description: Expense not found }
 *       500: { description: Failed to update expense }
 */
const STATUSES = new Set(["Approved", "Rejected", "Pending", "Draft"]);

// Who may move an expense to which status:
//   Approved / Rejected — the current approver or a tenant admin, while it is pending.
//   Pending / Draft     — the submitter, to (re)submit a draft or a rejected expense.
async function authoriseStatusChange(req, id, requested) {
  if (!STATUSES.has(requested)) {
    return { status: 400, error: "ApprovalStatus must be Approved, Rejected, Pending or Draft" };
  }
  const { rows } = await pool.query(`SELECT * FROM expenses WHERE id = $1`, [id]);
  const row = rows[0];
  if (!row) return { status: 404, error: "Expense not found" };
  if (access.isLegacy(req)) return null;

  const current = String(row.approval_status || "Pending");
  if (requested === "Approved" || requested === "Rejected") {
    if (!(await access.canDecideExpense(req, row))) {
      return { status: 403, error: "Only the current approver or a tenant admin can decide this expense." };
    }
    if (!/^pending/i.test(current)) {
      return { status: 409, error: "This expense is no longer awaiting approval." };
    }
    return null;
  }

  if (!access.sameEmail(req.auth.email, row.submitter_email)) {
    return { status: 403, error: "Only the person who submitted this expense can do that." };
  }
  const allowedFrom = requested === "Pending" ? /^(draft|rejected)$/i : /^draft$/i;
  if (!allowedFrom.test(current)) {
    return { status: 409, error: `An expense that is ${current} can't be moved to ${requested}.` };
  }
  return null;
}

async function handleStatusUpdate(req, res, failure) {
  try {
    const problem = await authoriseStatusChange(req, req.params.id, req.body?.ApprovalStatus);
    if (problem) return res.status(problem.status).json({ error: problem.error });
    const updated = await updateStatus(req.params.id, {
      ...req.body,
      UpdatedBy: access.actorEmail(req, req.body?.UpdatedBy),
    });
    return res.json(updated);
  } catch (error) {
    const status = error.status || 500;
    if (status === 500) console.error(`${failure}:`, error);
    return res.status(status).json({ error: error.message || `${failure}.` });
  }
}

router.put("/:id", (req, res) => handleStatusUpdate(req, res, "Failed to update expense status"));

/**
 * @swagger
 * /master-expense/by-id/{id}:
 *   put:
 *     summary: Update ApprovalStatus of a master expense by id (alias of PUT /{id} on Postgres)
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema: { type: string }
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [ApprovalStatus]
 *             properties:
 *               ApprovalStatus:
 *                 type: string
 *                 enum: [Approved, Rejected, Pending, Draft]
 *     responses:
 *       200: { description: ApprovalStatus updated }
 *       400: { description: ApprovalStatus is required or invalid }
 *       404: { description: Not found }
 */
router.put("/by-id/:id", (req, res) => handleStatusUpdate(req, res, "Failed to update ApprovalStatus"));

/* ------------------------------------------------------------------ *
 * Manual payment marking
 *
 * For tenants with no SAP connection there is nothing to post the approved
 * expense to, so payment never gets recorded anywhere. A super-admin can turn
 * on `manualPaymentEnabled` for such a tenant (tenant_config); the submitter's
 * finance person then ticks it off by hand here.
 *
 * The flag is deliberately checked server-side on every call — the dashboard
 * hides the button, but the endpoint must not rely on that.
 * ------------------------------------------------------------------ */

// Which tenant does this expense belong to? Expenses have no tenant column, so
// resolve it through the people on the record — submitter first, approver as fallback.
const resolveExpenseTenant = access.expenseTenant;

async function isManualPaymentEnabled(slug) {
  if (!slug) return false;
  const { rows } = await pool.query(
    `SELECT config FROM tenant_config WHERE slug = $1`,
    [slug],
  );
  return Boolean(rows[0]?.config?.manualPaymentEnabled);
}

// Only the submitter's finance person (employees.finance_manager_email) records
// payment. Managers only approve or reject; a manager who is also the finance
// person gets both. Tenant admins and whoever happened to finalise the expense
// (the manager, when no finance person is set) do not — so an expense whose
// submitter has no finance person can't be marked paid until one is set.
async function canMarkPaid(actorEmail, row) {
  const actor = (actorEmail || "").toLowerCase();
  if (!actor) return false;
  const finance = (await lookupFinanceManagerEmail(row.submitter_email)).toLowerCase();
  return Boolean(finance) && actor === finance;
}

/**
 * @swagger
 * /master-expense/{id}/payment:
 *   post:
 *     summary: Manually record that an approved expense has been paid
 *     description: |
 *       Only available when the expense's tenant has `manualPaymentEnabled`
 *       turned on by a super-admin (used when the tenant has no SAP connection
 *       to post payments through). The caller must be the submitter's finance
 *       person; managers, tenant admins and super-admins cannot.
 *     tags: [MasterExpense]
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema: { type: string }
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [UpdatedBy]
 *             properties:
 *               UpdatedBy:        { type: string, description: Email of the finance user }
 *               Paid:             { type: boolean, default: true, description: false reverses the mark }
 *               PaymentReference: { type: string, description: UTR / cheque / voucher no. }
 *               PaymentDate:      { type: string, description: "ISO date; defaults to now" }
 *               PaymentNote:      { type: string }
 *     responses:
 *       200: { description: Updated expense }
 *       400: { description: UpdatedBy is required }
 *       403: { description: Caller may not mark this expense paid }
 *       404: { description: Expense not found }
 *       409: { description: Not approved yet, or manual payment not enabled for the tenant }
 */
router.post("/:id/payment", async (req, res) => {
  const { id } = req.params;
  const { PaymentReference, PaymentDate, PaymentNote } = req.body || {};
  const paid = req.body?.Paid !== false; // default true
  // The signed-in caller; only a token-less request (report mode) names itself.
  const UpdatedBy = access.actorEmail(req, req.body?.UpdatedBy);

  if (!UpdatedBy) {
    return res.status(400).json({ error: "UpdatedBy is required" });
  }

  try {
    const { rows: existingRows } = await pool.query(
      `SELECT * FROM expenses WHERE id = $1`,
      [id],
    );
    if (!existingRows.length) {
      return res.status(404).json({ error: "Expense not found" });
    }

    const row = existingRows[0];
    // Tolerant match: the chatbot writes variants like "ApprovedByFinance"
    // straight into the DB, and clients normalize anything starting with
    // "approv" to Approved. Match that rather than the exact literal.
    if (!/^approv/i.test(row.approval_status || "")) {
      return res.status(409).json({
        error: "Only fully approved expenses can be marked as paid.",
      });
    }

    const slug = await resolveExpenseTenant(row);
    if (!slug) {
      return res.status(409).json({
        error: "Could not resolve the tenant for this expense.",
      });
    }
    if (!(await isManualPaymentEnabled(slug))) {
      return res.status(409).json({
        error: "Manual payment marking is not enabled for this tenant.",
      });
    }
    if (!(await canMarkPaid(UpdatedBy, row))) {
      return res.status(403).json({
        error: "Only the submitter's finance person can record payment.",
      });
    }

    // Idempotent: re-ticking an already-paid expense is a no-op, so a double
    // click doesn't stack duplicate history entries.
    const alreadyPaid = (row.data?.PaymentStatus || "Unpaid") === "Paid";
    if (paid === alreadyPaid) {
      return res.json(rowToShape(row));
    }

    const now = new Date().toISOString();
    const paidAt = paid ? (PaymentDate ? new Date(PaymentDate).toISOString() : now) : null;

    const historyEntry = {
      at: now,
      by: UpdatedBy,
      from: alreadyPaid ? "Paid" : "Unpaid",
      to: paid ? "Paid" : "Unpaid",
      action_status: paid ? "Payment Recorded" : "Payment Reversed",
      comments: paid
        ? `Payment marked as done manually by ${UpdatedBy}` +
          (PaymentReference ? ` (ref ${PaymentReference})` : "") +
          (PaymentNote ? `. ${PaymentNote}` : ".")
        : `Manual payment mark reversed by ${UpdatedBy}.`,
    };

    const mergedData = {
      ...row.data,
      PaymentStatus: paid ? "Paid" : "Unpaid",
      PaymentInfo: paid
        ? {
            Method: "Manual",
            PaidAt: paidAt,
            PaidBy: UpdatedBy,
            Reference: PaymentReference || "",
            Note: PaymentNote || "",
          }
        : null,
      LastActionAt: now,
      ApprovalHistory: [
        ...(Array.isArray(row.data?.ApprovalHistory) ? row.data.ApprovalHistory : []),
        historyEntry,
      ],
    };

    const { rows: updatedRows } = await pool.query(
      `UPDATE expenses SET data = $1, updated_at = NOW() WHERE id = $2 RETURNING *`,
      [mergedData, id],
    );

    const updated = rowToShape(updatedRows[0]);
    console.log(
      `POST /master-expense/${id}/payment ${paid ? "paid" : "unpaid"} ` +
      `tenant=${slug} by=${UpdatedBy} ref=${PaymentReference || "(none)"}`,
    );

    // In-app only — there is no email template for payment, and the submitter
    // is the only one who needs to hear about it.
    if (paid && row.submitter_email) {
      setImmediate(() =>
        recordInAppNotification("expense.paid", {
          expense: updated,
          recipient: row.submitter_email,
        }),
      );
    }

    return res.json(updated);
  } catch (error) {
    console.error("Error recording payment:", error);
    return res.status(500).json({ error: "Failed to record payment." });
  }
});

/**
 * @swagger
 * /master-expense/notify:
 *   post:
 *     summary: Lightweight notification trigger (no DB write)
 *     description: |
 *       Used by chatbot frontend after the expense has already been saved.
 *       Resolves the recipient automatically when omitted.
 *     tags: [MasterExpense]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [eventType, expense]
 *             properties:
 *               eventType:
 *                 type: string
 *                 enum: [expense.submitted, expense.resubmitted, expense.approved, expense.rejected]
 *               expense: { type: object }
 *               recipient: { type: string }
 *     responses:
 *       200: { description: Notification accepted }
 *       400: { description: Missing fields or no recipient resolvable }
 */
// Optional legacy employee-info service. Unset by default — the `employees`
// table below is the source of truth and covers every tenant, whereas the
// external service only knows one customer's directory.
const EMPLOYEE_INFO_URL = process.env.EMPLOYEE_INFO_URL || "";

async function lookupManagerEmail(submitterEmail) {
  if (!submitterEmail) return "";

  // Our own table first.
  try {
    const { rows } = await pool.query(
      `SELECT manager_email FROM employees WHERE LOWER(email) = LOWER($1) LIMIT 1`,
      [submitterEmail],
    );
    if (rows[0]?.manager_email) return rows[0].manager_email;
  } catch (e) {
    console.warn("lookupManagerEmail (local) failed:", e.message);
  }

  if (!EMPLOYEE_INFO_URL) return "";
  try {
    const url = `${EMPLOYEE_INFO_URL}?emp_email=${encodeURIComponent(submitterEmail)}`;
    const resp = await fetch(url);
    if (!resp.ok) return "";
    const info = await resp.json();
    return info?.ManagerEmail || "";
  } catch (e) {
    console.warn("lookupManagerEmail failed:", e.message);
    return "";
  }
}

const NOTIFY_EVENTS = new Set([
  "expense.submitted",
  "expense.resubmitted",
  "expense.approved",
  "expense.rejected",
]);

router.post("/notify", async (req, res) => {
  try {
    const { eventType, recipient } = req.body || {};
    const claimed = req.body?.expense;
    if (!eventType || !claimed) {
      return res.status(400).json({ error: "eventType and expense are required" });
    }
    if (!NOTIFY_EVENTS.has(eventType)) {
      return res.status(400).json({ error: "Unknown eventType" });
    }

    // The email is built from the stored expense, never from what the caller
    // sent, and goes only to someone on that expense — so this endpoint can't
    // be used to send arbitrary mail.
    const lookupId = claimed.id || claimed.ExpenseId;
    if (!lookupId) return res.status(400).json({ error: "expense.id is required" });
    const { rows: stored } = await pool.query(
      `SELECT * FROM expenses WHERE id = $1 OR unique_key = $1 LIMIT 1`,
      [String(lookupId)],
    );
    if (!stored.length) return res.status(404).json({ error: "Expense not found" });
    if (!(await access.canViewExpense(req, stored[0]))) return access.deny(res);
    const expense = rowToShape(stored[0]);
    if (recipient) {
      const manager = await lookupManagerEmail(expense.SubmitterEmail);
      const onRecord = [expense.SubmitterEmail, expense.ApproverEmail, manager];
      if (!onRecord.some((email) => access.sameEmail(email, recipient))) {
        return res.status(400).json({ error: "recipient must be the submitter or an approver of this expense" });
      }
    }

    let to = recipient || "";
    if (!to) {
      if (eventType === "expense.submitted" || eventType === "expense.resubmitted") {
        to = await lookupManagerEmail(expense.SubmitterEmail);
      } else if (eventType === "expense.approved" || eventType === "expense.rejected") {
        to = expense.SubmitterEmail || "";
      }
    }

    if (!to) {
      return res.status(400).json({
        error: "Could not resolve recipient. Pass `recipient` explicitly or ensure SubmitterEmail is set.",
      });
    }

    const expenseForTemplate = {
      ...expense,
      ApproverEmail:
        expense.ApproverEmail ||
        ((eventType === "expense.submitted" || eventType === "expense.resubmitted") ? to : expense.ApproverEmail),
    };

    setImmediate(() => safeNotify(eventType, { expense: expenseForTemplate, recipient: to }));

    return res.status(200).json({ accepted: true, recipient: to });
  } catch (err) {
    console.error("Error in /notify:", err);
    return res.status(500).json({ error: "Failed to enqueue notification" });
  }
});

module.exports = router;
// Shared with the AskMira link (routes/askmira.js), so a claim filed or decided
// from Ask Mira follows exactly the same rules as one in ExpGenie.
module.exports.createExpense = createExpense;
module.exports.resolveApprover = resolveApprover;
module.exports.updateStatus = updateStatus;
module.exports.rowToShape = rowToShape;
