// The pieces behind filing expenses from the dashboard that need no database:
// reading a file's type, where receipts are stored, which links the server
// will fetch, and how bill numbers, dates and amounts are cleaned up.

const { describe, test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const http = require("http");

process.env.DATABASE_URL ||= "postgres://unused@127.0.0.1:1/unused";
process.env.AUTH_JWT_SECRET ||= "unit-test-secret-0123456789-0123456789";

const receipts = require("../utils/receiptFiles");
const { fetchRemoteFile, normalizeShareLink, isPublicAddress, RemoteFileError } = require("../utils/remoteFile");
const intake = require("../routes/expenseIntake")._test;

const PDF = Buffer.from("%PDF-1.7\n%âãÏÓ\n1 0 obj\n");
const JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46]);
const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13]);
const GIF = Buffer.from("GIF89a....");
const HTML = Buffer.from("  <!DOCTYPE html><html><body>Sign in</body></html>");

describe("receipt files", () => {
  test("the type comes from the bytes, and only PDF / JPEG / PNG pass", () => {
    assert.deepEqual(receipts.sniffReceiptType(PDF), { mime: "application/pdf", ext: "pdf" });
    assert.deepEqual(receipts.sniffReceiptType(JPEG), { mime: "image/jpeg", ext: "jpg" });
    assert.deepEqual(receipts.sniffReceiptType(PNG), { mime: "image/png", ext: "png" });
    assert.equal(receipts.sniffReceiptType(GIF), null);
    assert.equal(receipts.sniffReceiptType(HTML), null);
    assert.equal(receipts.sniffReceiptType(Buffer.alloc(0)), null);
    assert.equal(receipts.looksLikeHtml(HTML), true);
    assert.equal(receipts.looksLikeHtml(PDF), false);
  });

  test("receipts land in the same folder the chatbot uses", () => {
    // bot-backend-source s3_blob.py: _safe_key_part(user_id)
    assert.equal(receipts.receiptFolder("Anaya.Khanna@xeltrion.com"), "anaya.khanna_xeltrion.com");
    assert.equal(receipts.safeKeyPart("__a b/c__"), "a_b_c");
    assert.equal(receipts.safeKeyPart("///"), "anon");
    const path = receipts.receiptObjectPath("emp@acme.com", "bill.pdf");
    assert.match(path, /^emp_acme\.com\/\d{8}_\d{6}_[0-9a-f]{10}_bill\.pdf$/);
    assert.notEqual(path, receipts.receiptObjectPath("emp@acme.com", "bill.pdf"), "paths are unguessable");
  });

  test("the stored name ends in the type the bytes really are", () => {
    assert.equal(receipts.receiptFileName("Bill.PDF", "png"), "Bill.png");
    assert.equal(receipts.receiptFileName("../../etc/passwd", "pdf"), "passwd.pdf");
    assert.equal(receipts.receiptFileName("C:\\Users\\me\\scan 1.jpeg", "jpg"), "scan 1.jpg");
    assert.equal(receipts.receiptFileName("", "jpg"), "receipt.jpg");
  });

  test("a receipt is someone's own only in their folder of the receipts bucket", () => {
    const mine = `s3://${receipts.RECEIPT_BUCKET}/emp_acme.com/20261129_101010_ab_bill.pdf`;
    assert.equal(receipts.isOwnReceipt(mine, "emp@acme.com"), true);
    assert.equal(receipts.isOwnReceipt(mine, "EMP@ACME.COM"), true);
    assert.equal(receipts.isOwnReceipt(mine, "other@acme.com"), false);
    assert.equal(receipts.isOwnReceipt("s3://avatars/emp_acme.com/x.png", "emp@acme.com"), false);
    assert.equal(receipts.isOwnReceipt(`s3://${receipts.RECEIPT_BUCKET}/emp_acme.com/../other/x.pdf`, "emp@acme.com"), false);
    assert.equal(receipts.isOwnReceipt("https://example.com/emp_acme.com/x.pdf", "emp@acme.com"), false);
  });
});

describe("which links the server may fetch", () => {
  test("private, local and reserved addresses are refused", () => {
    for (const ip of [
      "127.0.0.1", "127.8.8.8", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1",
      "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1",
      "::1", "::", "fe80::1", "fe80::1%eth0", "fc00::1", "fd12:3456::1", "ff02::1",
      "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:7f00:1", "64:ff9b::a00:1", "2002:7f00:1::",
      "2001:db8::1", "not-an-ip", "",
    ]) {
      assert.equal(isPublicAddress(ip), false, `${ip} must be refused`);
    }
  });

  test("public addresses are allowed", () => {
    for (const ip of ["8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"]) {
      assert.equal(isPublicAddress(ip), true, `${ip} must be allowed`);
    }
  });

  test("share links become direct downloads", () => {
    assert.equal(
      normalizeShareLink("https://drive.google.com/file/d/1AbC_d-9/view?usp=sharing"),
      "https://drive.google.com/uc?export=download&id=1AbC_d-9",
    );
    assert.equal(
      normalizeShareLink("https://drive.google.com/open?id=XyZ"),
      "https://drive.google.com/uc?export=download&id=XyZ",
    );
    assert.equal(normalizeShareLink("https://www.dropbox.com/s/abc/bill.pdf?dl=0"), "https://www.dropbox.com/s/abc/bill.pdf?dl=1");
    assert.equal(normalizeShareLink("https://example.com/r/bill.png?x=1"), "https://example.com/r/bill.png?x=1");
  });
});

describe("links the server refuses to fetch", () => {
  const rejectsWith = (promise, code) =>
    assert.rejects(promise, (err) => {
      assert.ok(err instanceof RemoteFileError, `expected RemoteFileError, got ${err}`);
      assert.equal(err.code, code, err.message);
      return true;
    });

  test("the server's own and private addresses", async () => {
    await rejectsWith(fetchRemoteFile("http://127.0.0.1/bill.pdf"), "blocked_address");
    await rejectsWith(fetchRemoteFile("http://[::1]/bill.pdf"), "blocked_address");
    await rejectsWith(fetchRemoteFile("http://localhost/bill.pdf"), "blocked_address");
    await rejectsWith(fetchRemoteFile("http://169.254.169.254/latest/meta-data/"), "blocked_address");
    await rejectsWith(fetchRemoteFile("http://10.0.0.5/bill.pdf"), "blocked_address");
    await rejectsWith(fetchRemoteFile("http://[::ffff:127.0.0.1]/bill.pdf"), "blocked_address");
  });

  test("odd ports, schemes and credentials", async () => {
    await rejectsWith(fetchRemoteFile("https://example.com:8443/bill.pdf"), "blocked_address");
    await rejectsWith(fetchRemoteFile("ftp://example.com/bill.pdf"), "invalid_url");
    await rejectsWith(fetchRemoteFile("file:///etc/passwd"), "invalid_url");
    await rejectsWith(fetchRemoteFile("https://user:pw@example.com/bill.pdf"), "invalid_url");
    await rejectsWith(fetchRemoteFile("not a url"), "invalid_url");
  });
});

// A local server stands in for a public one: the fetcher sees http://127.0.0.1/…
// (port 80) and an address guard that admits it, and the request is routed to
// the server's real port underneath.
describe("download behaviour", () => {
  let server;
  let port;
  const bodies = {
    "/bill.pdf": [200, { "Content-Type": "application/pdf" }, PDF],
    "/download": [200, { "Content-Disposition": "attachment; filename*=UTF-8''Hotel%20bill.png" }, PNG],
    "/big": [200, {}, Buffer.concat([JPEG, Buffer.alloc(4096)])],
    "/private": [403, {}, Buffer.from("no")],
  };

  before(async () => {
    server = http.createServer((req, res) => {
      const path = new URL(req.url, "http://x").pathname;
      if (path === "/hop") {
        res.writeHead(302, { Location: "/bill.pdf" });
        return res.end();
      }
      if (path === "/loop") {
        res.writeHead(302, { Location: "/loop" });
        return res.end();
      }
      if (path === "/to-metadata") {
        res.writeHead(302, { Location: "http://169.254.169.254/latest/meta-data/" });
        return res.end();
      }
      if (path === "/chunked") {
        res.writeHead(200, { "Transfer-Encoding": "chunked" });
        res.write(JPEG);
        res.write(Buffer.alloc(3000));
        return res.end(Buffer.alloc(3000));
      }
      if (path === "/slow") return void setTimeout(() => res.end(PDF), 1500);
      const [status, headers, body] = bodies[path] || [404, {}, Buffer.alloc(0)];
      res.writeHead(status, headers);
      res.end(body);
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    port = server.address().port;
  });

  after(() => new Promise((resolve) => server.close(resolve)));

  // Patch the request so "http://127.0.0.1/…" reaches the test server's port.
  async function fetchLocal(path, options = {}) {
    const original = http.request;
    http.request = (url, opts, ...rest) => {
      const target = new URL(url);
      if (target.hostname === "127.0.0.1" && !target.port) target.port = String(port);
      return original.call(http, target, opts, ...rest);
    };
    try {
      return await fetchRemoteFile(`http://127.0.0.1${path}`, {
        isAllowedAddress: (ip) => ip === "127.0.0.1",
        ...options,
      });
    } finally {
      http.request = original;
    }
  }

  const rejectsWith = (promise, code) =>
    assert.rejects(promise, (err) => {
      assert.ok(err instanceof RemoteFileError, `expected RemoteFileError, got ${err}`);
      assert.equal(err.code, code, err.message);
      return true;
    });

  test("downloads the file and keeps its name", async () => {
    const got = await fetchLocal("/bill.pdf");
    assert.equal(got.fileName, "bill.pdf");
    assert.ok(got.buffer.equals(PDF));
    const named = await fetchLocal("/download");
    assert.equal(named.fileName, "Hotel bill.png", "Content-Disposition wins over the path");
  });

  test("follows redirects, but not forever and never into a private address", async () => {
    const got = await fetchLocal("/hop");
    assert.ok(got.buffer.equals(PDF));
    assert.match(got.finalUrl, /\/bill\.pdf$/);
    await rejectsWith(fetchLocal("/loop"), "too_many_redirects");
    await rejectsWith(fetchLocal("/to-metadata"), "blocked_address");
  });

  test("stops at the size limit, declared or not", async () => {
    await rejectsWith(fetchLocal("/big", { maxBytes: 1024 }), "too_large");
    await rejectsWith(fetchLocal("/chunked", { maxBytes: 1024 }), "too_large");
    const ok = await fetchLocal("/chunked", { maxBytes: 10_000 });
    assert.equal(ok.buffer.length, JPEG.length + 6000);
  });

  test("explains error pages and slow links", async () => {
    await assert.rejects(fetchLocal("/private"), (err) => {
      assert.equal(err.code, "http_error");
      assert.match(err.message, /403/);
      assert.match(err.message, /shared/);
      return true;
    });
    await rejectsWith(fetchLocal("/slow", { timeoutMs: 300 }), "timeout");
  });
});

describe("cleaning up what was typed", () => {
  test("bill numbers follow the chatbot's rule", () => {
    assert.equal(intake.sanitizeBillNumber("INV #12/34-56"), "INV12/34-56");
    assert.equal(intake.sanitizeBillNumber("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), "ABCDEFGHIJKLMNOP");
    assert.equal(intake.sanitizeBillNumber(""), "");
  });

  test("generated bill numbers are short, valid and never repeat", () => {
    const seen = new Set();
    for (let i = 0; i < 500; i++) {
      const n = intake.generateBillNumber("Anaya Khanna");
      assert.ok(n.length <= 16, n);
      assert.equal(intake.sanitizeBillNumber(n), n);
      assert.ok(n.startsWith("Anaya"));
      seen.add(n);
    }
    assert.equal(seen.size, 500);
  });

  test("dates, financial years and amounts", () => {
    assert.equal(intake.validDate("2026-02-28"), true);
    assert.equal(intake.validDate("2026-02-30"), false);
    assert.equal(intake.validDate("28-02-2026"), false);
    assert.equal(intake.financialYear("2026-03-31"), "2025-2026");
    assert.equal(intake.financialYear("2026-04-01"), "2026-2027");
    assert.equal(intake.parseAmount("₹1,234.50"), 1234.5);
    assert.equal(intake.parseAmount("Rs. 500"), 500);
    assert.equal(intake.parseAmount(99.9), 99.9);
    assert.ok(Number.isNaN(intake.parseAmount("")));
    assert.ok(Number.isNaN(intake.parseAmount("abc")));
  });

  test("the claim is held to the grade's limit unless it pays actuals", () => {
    assert.equal(intake.claimAmountFor(2000, { cap: 1500, isActuals: false }), 1500);
    assert.equal(intake.claimAmountFor(1200, { cap: 1500, isActuals: false }), 1200);
    assert.equal(intake.claimAmountFor(2000, { cap: 0, isActuals: true }), 2000);
    assert.equal(intake.claimAmountFor(2000, null), 2000);
  });
});
