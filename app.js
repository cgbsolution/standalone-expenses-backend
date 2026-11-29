// The Express app: middleware, routes and the boot-time schema touch-ups.
// index.js starts it; tests load it without listening (tests/).

const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
const swaggerJsDoc = require("swagger-jsdoc");
const swaggerUi = require("swagger-ui-express");

dotenv.config();

const { authenticate } = require("./middleware/auth");

const app = express();
app.disable("x-powered-by");

// Browsers may call the API only from these origins (the dashboard). The mobile
// app is not a browser and is unaffected. Unset = any origin, with a warning.
const corsOrigins = String(process.env.CORS_ORIGINS || "")
  .split(",")
  .map((o) => o.trim().replace(/\/+$/, ""))
  .filter(Boolean);
if (!corsOrigins.length) {
  console.warn("[cors] CORS_ORIGINS is not set — any website may call this API from a browser.");
}
app.use(cors(corsOrigins.length ? { origin: corsOrigins } : undefined));
// Keep the exact bytes too: AskMira's calls are signed over the raw body.
app.use(
  express.json({
    limit: "25mb",
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  }),
);
app.use(express.urlencoded({ limit: "25mb", extended: true }));

// Every route below needs a signed-in caller unless listed public in middleware/auth.js.
app.use(authenticate);

const swaggerOptions = {
  definition: {
    openapi: "3.0.0",
    info: {
      title: "Expense Tracker API",
      version: "1.0.0",
      description: "API to manage expenses (Master Expenses, Invoices, etc.)",
    },
    servers: [
      {
        url: process.env.BASE_URL || `http://localhost:${process.env.PORT || 5000}`,
      },
    ],
  },
  apis: ["./routes/*.js"],
};

const swaggerDocs = swaggerJsDoc(swaggerOptions);
app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(swaggerDocs));

// AskMira (HRMS) link — mounted first so /integrations/:slug never shadows it.
// Off unless ASKMIRA_SHARED_SECRET is set. See routes/askmira.js.
const askmira = require("./routes/askmira");
// AskMira's platform creating or attaching a workspace: off unless ASKMIRA_PLATFORM_SECRET is set.
app.use("/integrations/askmira/platform", require("./routes/askmira_platform").platformRouter);
app.use("/integrations/askmira", askmira.integrationRouter);
app.use("/auth/askmira", askmira.authRouter);
// A workspace admin's "AskMira connection" screen and Allow (signed in, unlike the two above).
app.use("/askmira-connection", askmira.connectionRouter);

const masterExpenseRoute = require("./routes/masterExpense");
app.use("/master-expense", masterExpenseRoute);

// Filing expenses from the dashboard: the form and the Excel bulk upload.
app.use("/expense-intake", require("./routes/expenseIntake"));

const authRoute = require("./routes/auth");
app.use("/auth", authRoute);

const usersRoute = require("./routes/users");
app.use("/users", usersRoute);

const tenantsRoute = require("./routes/tenants");
app.use("/tenants", tenantsRoute);

const adminRoute = require("./routes/admin");
app.use("/admin", adminRoute);

const storageRoute = require("./routes/storage");
app.use("/storage", storageRoute);

const notificationsRoute = require("./routes/notifications");
app.use("/notifications", notificationsRoute);

const integrationsRoute = require("./routes/integrations");
app.use("/integrations", integrationsRoute);

app.use("/categories", require("./routes/categories"));
app.use("/tenant-config", require("./routes/tenantConfig"));
app.use("/rules", require("./routes/rules"));
app.use("/master-config", require("./routes/masterConfig"));

app.get("/", (req, res) => {
  res.status(200).json({ status: "OK", message: "Expense Tracker API running" });
});

app.use((req, res) => {
  res.status(404).json({ error: "Route not found" });
});

app.use((err, req, res, next) => {
  console.error("Server Error:", err.stack);
  res.status(500).json({ error: "Internal Server Error" });
});

// One-time, idempotent schema touch-ups for tables/columns added after the
// initial deploy. Safe to run on every boot; a no-op once applied.
const pool = require("./dbClient");
const { ensurePasswordResetTable } = require("./utils/passwordTokens");
async function ensureSchema() {
  try {
    await pool.query(`ALTER TABLE tenant_settings ADD COLUMN IF NOT EXISTS name TEXT`);
    // Self-service profile fields set from the mobile app / dashboard profile page.
    await pool.query(`ALTER TABLE employees ADD COLUMN IF NOT EXISTS avatar_url TEXT`);
    await pool.query(`ALTER TABLE employees ADD COLUMN IF NOT EXISTS integration_provider TEXT`);
    // Tokens issued before this moment are refused (set on password reset).
    await pool.query(`ALTER TABLE employees ADD COLUMN IF NOT EXISTS auth_valid_after TIMESTAMPTZ`);
    // AskMira link: which employees AskMira manages, and who it has switched off.
    await pool.query(`ALTER TABLE employees ADD COLUMN IF NOT EXISTS askmira_user_id TEXT`);
    await pool.query(`ALTER TABLE employees ADD COLUMN IF NOT EXISTS deactivated_at TIMESTAMPTZ`);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS askmira_links (
        askmira_tenant_id TEXT PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    // A workspace's own connection to AskMira, made from AskMira's Connectors (routes/askmira.js):
    // only a nonce is kept; the secret is derived from it and AUTH_JWT_SECRET.
    await pool.query(`ALTER TABLE askmira_links ADD COLUMN IF NOT EXISTS secret_nonce TEXT`);
    await pool.query(`ALTER TABLE askmira_links ADD COLUMN IF NOT EXISTS askmira_name TEXT`);
    await pool.query(`ALTER TABLE askmira_links ADD COLUMN IF NOT EXISTS askmira_origin TEXT`);
    await pool.query(`ALTER TABLE askmira_links ADD COLUMN IF NOT EXISTS connected_at TIMESTAMPTZ`);
    await pool.query(`ALTER TABLE askmira_links ADD COLUMN IF NOT EXISTS connected_by TEXT`);
    // One-time codes from "Allow", swapped by AskMira's server; only their hash is kept.
    await pool.query(`
      CREATE TABLE IF NOT EXISTS askmira_connect_codes (
        code_hash TEXT PRIMARY KEY,
        slug TEXT NOT NULL,
        askmira_tenant_id TEXT NOT NULL,
        askmira_name TEXT,
        askmira_origin TEXT,
        challenge TEXT NOT NULL,
        user_email TEXT,
        expires_at TIMESTAMPTZ NOT NULL,
        used_at TIMESTAMPTZ
      )
    `);
    // One-time AskMira sign-in links that have been used.
    await pool.query(`
      CREATE TABLE IF NOT EXISTS askmira_launches (
        jti TEXT PRIMARY KEY,
        expires_at TIMESTAMPTZ NOT NULL
      )
    `);
    await ensurePasswordResetTable();

    // In-app notifications. One row per workflow event (submitted / approved /
    // rejected / resubmitted), addressed to a single recipient email. Written by
    // the notifier at the same points the approval emails fire.
    await pool.query(`
      CREATE TABLE IF NOT EXISTS notifications (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        recipient_email TEXT NOT NULL,
        type TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        expense_id TEXT,
        actor_email TEXT,
        read BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_notifications_recipient
      ON notifications (LOWER(recipient_email), created_at DESC)
    `);

    // Per-tenant integration settings (SAP ERP posting, HRMS employee sync).
    // One row per tenant slug; each provider's config lives in a JSONB blob so
    // fields can evolve without migrations. Secrets are stored here but never
    // returned by the API (see routes/integrations.js).
    await pool.query(`
      CREATE TABLE IF NOT EXISTS tenant_integrations (
        slug TEXT PRIMARY KEY,
        sap JSONB NOT NULL DEFAULT '{}'::jsonb,
        hrms JSONB NOT NULL DEFAULT '{}'::jsonb,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    // Expense categories (per tenant) — name, colour/icon, monthly budget, GL map.
    await pool.query(`
      CREATE TABLE IF NOT EXISTS expense_categories (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        color TEXT NOT NULL DEFAULT '#6366F1',
        icon TEXT NOT NULL DEFAULT 'folder',
        monthly_budget NUMERIC NOT NULL DEFAULT 0,
        gl_account TEXT NOT NULL DEFAULT '',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_categories_slug ON expense_categories (slug)`);
    // A category name is unique within a tenant. Also the ON CONFLICT target
    // used by scripts/copy-tenant-config.js — without it that script errors on
    // a freshly-provisioned database.
    await pool.query(
      `CREATE UNIQUE INDEX IF NOT EXISTS uq_categories_slug_name ON expense_categories (slug, name)`
    );
    // Master-sheet attributes on categories (bot enforces; dashboard displays).
    await pool.query(`ALTER TABLE expense_categories ADD COLUMN IF NOT EXISTS normalized TEXT`);
    await pool.query(`ALTER TABLE expense_categories ADD COLUMN IF NOT EXISTS requires_bill BOOLEAN NOT NULL DEFAULT TRUE`);
    await pool.query(`ALTER TABLE expense_categories ADD COLUMN IF NOT EXISTS excluded_from_auto_approve BOOLEAN NOT NULL DEFAULT FALSE`);
    await pool.query(`ALTER TABLE expense_categories ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE`);
    await pool.query(`ALTER TABLE expense_categories ADD COLUMN IF NOT EXISTS gl_project TEXT NOT NULL DEFAULT ''`);
    await pool.query(`ALTER TABLE expense_categories ADD COLUMN IF NOT EXISTS gl_crm TEXT NOT NULL DEFAULT ''`);

    // Per-tenant output/policy rules + grade-wise policy caps (from the master sheet).
    await pool.query(`
      CREATE TABLE IF NOT EXISTS tenant_rules (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        slug TEXT NOT NULL, rule_id TEXT NOT NULL,
        enabled BOOLEAN NOT NULL DEFAULT TRUE, priority INT NOT NULL DEFAULT 0,
        rule_group TEXT NOT NULL DEFAULT '', rule_type TEXT NOT NULL DEFAULT '',
        params JSONB NOT NULL DEFAULT '{}'::jsonb,
        UNIQUE (slug, rule_id)
      )
    `);
    await pool.query(`
      CREATE TABLE IF NOT EXISTS tenant_policy_caps (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        slug TEXT NOT NULL, normalized TEXT NOT NULL, grade TEXT NOT NULL,
        cap_amount NUMERIC NOT NULL DEFAULT 0,
        is_actuals BOOLEAN NOT NULL DEFAULT FALSE, self_approve BOOLEAN NOT NULL DEFAULT TRUE,
        UNIQUE (slug, normalized, grade)
      )
    `);

    // Workspace / platform configuration (per tenant slug; '__platform__' = global).
    await pool.query(`
      CREATE TABLE IF NOT EXISTS tenant_config (
        slug TEXT PRIMARY KEY,
        config JSONB NOT NULL DEFAULT '{}'::jsonb,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    // Receipts uploaded from the dashboard's expense form / bulk upload
    // (routes/expenseIntake.js). The server's own record of who uploaded which
    // file and its hash — a claim may only attach files its submitter uploaded,
    // and duplicate checks never rely on a hash the browser reports.
    await pool.query(`
      CREATE TABLE IF NOT EXISTS expense_receipt_uploads (
        blob_url TEXT PRIMARY KEY,
        uploader_email TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        file_name TEXT NOT NULL,
        content_type TEXT NOT NULL,
        size_bytes INT NOT NULL,
        source_url TEXT,
        expense_id TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await pool.query(
      `CREATE INDEX IF NOT EXISTS idx_receipt_uploads_uploader ON expense_receipt_uploads (LOWER(uploader_email))`
    );

    // Approval routing rules (per tenant) — conditions + action, priority-ordered.
    await pool.query(`
      CREATE TABLE IF NOT EXISTS approval_rules (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        slug TEXT NOT NULL,
        name TEXT NOT NULL,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        priority INT NOT NULL DEFAULT 0,
        conditions JSONB NOT NULL DEFAULT '{}'::jsonb,
        action TEXT NOT NULL DEFAULT 'route',
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_rules_slug ON approval_rules (slug)`);
  } catch (err) {
    console.error("Schema ensure skipped:", err.message);
  }
}

module.exports = { app, ensureSchema };
