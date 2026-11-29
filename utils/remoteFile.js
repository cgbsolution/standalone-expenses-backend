// Download a receipt from a link someone typed into the bulk-upload sheet.
//
// Any employee can make the server fetch a URL here, so unlike the admin-only
// "test connection" check (utils/safeUrl.js) this refuses every non-public
// address — private networks included — and checks the address the socket
// actually connects to, not a lookup done beforehand (which DNS rebinding
// would defeat). Every redirect hop is checked the same way.
//
// Common share links are turned into their direct-download form first, so a
// Google Drive or Dropbox link pasted from the browser works as is.

const http = require("http");
const https = require("https");
const dns = require("dns");
const net = require("net");

const DEFAULTS = {
  maxBytes: 10 * 1024 * 1024,
  timeoutMs: 20_000,
  maxRedirects: 5,
};
const ALLOWED_PORTS = new Set(["", "80", "443"]);

class RemoteFileError extends Error {
  constructor(message, code = "fetch_failed") {
    super(message);
    this.code = code;
  }
}

function v4ToInt(ip) {
  return ip.split(".").reduce((n, part) => (n << 8) + Number(part), 0) >>> 0;
}

// [network, prefix length] — loopback, private, CGNAT, link-local, test nets,
// benchmarking, multicast and reserved space.
const BLOCKED_V4 = [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
  ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
].map(([base, bits]) => ({ base: v4ToInt(base), mask: bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0 }));

function isPublicV4(ip) {
  const n = v4ToInt(ip);
  return !BLOCKED_V4.some(({ base, mask }) => ((n & mask) >>> 0) === base);
}

/** Expand an IPv6 address to its 8 groups, or null if it isn't one. */
function v6Groups(ip) {
  let value = ip.toLowerCase().split("%")[0];
  // A trailing dotted quad (::ffff:1.2.3.4) becomes two hex groups.
  const quad = /(\d+\.\d+\.\d+\.\d+)$/.exec(value);
  if (quad) {
    if (!net.isIPv4(quad[1])) return null;
    const n = v4ToInt(quad[1]);
    value = value.slice(0, -quad[1].length) + `${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }
  const halves = value.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  const groups = [...head, ...Array(Math.max(fill, 0)).fill("0"), ...tail].map((g) => parseInt(g || "0", 16));
  return groups.length === 8 && groups.every((g) => Number.isInteger(g) && g >= 0 && g <= 0xffff) ? groups : null;
}

function isPublicV6(ip) {
  const g = v6Groups(ip);
  if (!g) return false;
  if (g.every((x) => x === 0)) return false; // ::
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return false; // ::1
  const embeddedV4 = () => `${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
  // ::ffff:a.b.c.d (mapped) and ::a.b.c.d (compatible) reach IPv4 space.
  if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) return isPublicV4(embeddedV4());
  // 64:ff9b::/96 NAT64 — judge the IPv4 address it translates to.
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return isPublicV4(embeddedV4());
  if ((g[0] & 0xfe00) === 0xfc00) return false; // fc00::/7 unique local
  if ((g[0] & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
  if ((g[0] & 0xffc0) === 0xfec0) return false; // fec0::/10 site-local (deprecated)
  if ((g[0] & 0xff00) === 0xff00) return false; // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false; // 2001:db8::/32 documentation
  if (g[0] === 0x0100 && g.slice(1, 4).every((x) => x === 0)) return false; // 100::/64 discard
  if (g[0] === 0x2002) return isPublicV4(`${g[1] >> 8}.${g[1] & 0xff}.${g[2] >> 8}.${g[2] & 0xff}`); // 6to4
  return true;
}

/** May the server connect to this IP on a user's behalf? */
function isPublicAddress(ip) {
  if (net.isIPv4(ip)) return isPublicV4(ip);
  if (net.isIPv6(ip)) return isPublicV6(ip);
  return false;
}

/**
 * Share links → direct downloads. Leaves anything unrecognised alone.
 *   drive.google.com/file/d/<id>/view   → drive.google.com/uc?export=download&id=<id>
 *   drive.google.com/open?id=<id>       → same
 *   dropbox.com/…?dl=0                  → dl=1
 */
function normalizeShareLink(raw) {
  let url;
  try {
    url = new URL(String(raw).trim());
  } catch {
    return String(raw || "").trim();
  }
  const host = url.hostname.toLowerCase();
  if (host === "drive.google.com" || host === "docs.google.com") {
    const id =
      /\/file\/d\/([A-Za-z0-9_-]+)/.exec(url.pathname)?.[1] ||
      (/^\/(open|uc)$/.test(url.pathname) ? url.searchParams.get("id") : null);
    if (id) return `https://drive.google.com/uc?export=download&id=${encodeURIComponent(id)}`;
  }
  if (host === "www.dropbox.com" || host === "dropbox.com") {
    url.searchParams.delete("dl");
    url.searchParams.set("dl", "1");
    return url.toString();
  }
  return url.toString();
}

function parseTarget(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new RemoteFileError("That is not a valid link.", "invalid_url");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new RemoteFileError("Only http and https links can be fetched.", "invalid_url");
  }
  if (url.username || url.password) {
    throw new RemoteFileError("Links with a username or password in them can't be fetched.", "invalid_url");
  }
  if (!ALLOWED_PORTS.has(url.port)) {
    throw new RemoteFileError("Only links on the standard web ports (80, 443) can be fetched.", "blocked_address");
  }
  return url;
}

/** dns.lookup that fails when any address for the name is off limits. */
function guardedLookup(isAllowedAddress) {
  return (hostname, options, callback) => {
    const opts = typeof options === "object" && options ? options : { family: options || 0 };
    dns.lookup(hostname, { ...opts, all: true }, (err, addresses) => {
      if (err) return callback(err);
      const list = Array.isArray(addresses) ? addresses : [];
      if (!list.length || list.some((a) => !isAllowedAddress(a.address))) {
        return callback(new RemoteFileError("That link points to a private or local address.", "blocked_address"));
      }
      if (opts.all) return callback(null, list);
      return callback(null, list[0].address, list[0].family);
    });
  };
}

function fileNameFrom(disposition, url) {
  const header = String(disposition || "");
  const star = /filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/.exec(header);
  if (star) {
    try {
      return decodeURIComponent(star[1].trim().replace(/^"|"$/g, ""));
    } catch {}
  }
  const plain = /filename\s*=\s*"?([^";]+)"?/i.exec(header);
  if (plain) return plain[1].trim();
  const last = url.pathname.split("/").filter(Boolean).pop() || "";
  try {
    return decodeURIComponent(last);
  } catch {
    return last;
  }
}

function requestOnce(url, { isAllowedAddress, maxBytes, deadline }) {
  return new Promise((resolve, reject) => {
    const host = url.hostname.replace(/^\[|\]$/g, "");
    // An IP literal never goes through `lookup`, so check it here.
    if (net.isIP(host) && !isAllowedAddress(host)) {
      return reject(new RemoteFileError("That link points to a private or local address.", "blocked_address"));
    }
    if (host.toLowerCase() === "localhost" || host.toLowerCase().endsWith(".localhost")) {
      return reject(new RemoteFileError("That link points to a private or local address.", "blocked_address"));
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) return reject(new RemoteFileError("The link took too long to respond.", "timeout"));

    const lib = url.protocol === "https:" ? https : http;
    const req = lib.request(url, {
      method: "GET",
      agent: false,
      lookup: guardedLookup(isAllowedAddress),
      headers: {
        "User-Agent": "ExpGenie-ReceiptFetcher/1.0",
        Accept: "application/pdf,image/png,image/jpeg,*/*;q=0.5",
        "Accept-Encoding": "identity",
      },
    });
    const timer = setTimeout(
      () => req.destroy(new RemoteFileError("The link took too long to respond.", "timeout")),
      remaining,
    );
    const done = (fn) => (value) => {
      clearTimeout(timer);
      fn(value);
    };

    req.on("error", done((err) => {
      if (err instanceof RemoteFileError) return reject(err);
      if (err && err.code === "ENOTFOUND") return reject(new RemoteFileError("That link's website could not be found.", "not_found"));
      reject(new RemoteFileError("Could not download from that link.", "fetch_failed"));
    }));

    req.on("response", (res) => {
      const status = res.statusCode || 0;
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        clearTimeout(timer);
        return resolve({ redirect: res.headers.location });
      }
      if (status < 200 || status >= 300) {
        res.resume();
        clearTimeout(timer);
        const hint = status === 401 || status === 403
          ? " Make sure the file is shared so anyone with the link can view it."
          : "";
        return reject(new RemoteFileError(`The link answered with an error (${status}).${hint}`, "http_error"));
      }
      const declared = Number(res.headers["content-length"]);
      if (Number.isFinite(declared) && declared > maxBytes) {
        res.destroy();
        clearTimeout(timer);
        return reject(new RemoteFileError(`The file is larger than ${Math.round(maxBytes / 1048576)} MB.`, "too_large"));
      }
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > maxBytes) {
          // Settle first: destroying the stream also fires "aborted".
          clearTimeout(timer);
          reject(new RemoteFileError(`The file is larger than ${Math.round(maxBytes / 1048576)} MB.`, "too_large"));
          res.destroy();
          return;
        }
        chunks.push(chunk);
      });
      res.on("error", done(reject));
      res.on("aborted", done(() => reject(new RemoteFileError("The download was interrupted.", "fetch_failed"))));
      res.on("end", done(() =>
        resolve({
          buffer: Buffer.concat(chunks),
          contentType: String(res.headers["content-type"] || ""),
          disposition: res.headers["content-disposition"],
        }),
      ));
    });
    req.end();
  });
}

/**
 * Fetch a file from a public link.
 * @returns {Promise<{ buffer: Buffer, contentType: string, fileName: string, finalUrl: string }>}
 * @throws {RemoteFileError} with a message fit to show the person who pasted the link
 */
async function fetchRemoteFile(rawUrl, options = {}) {
  const { maxBytes, timeoutMs, maxRedirects } = { ...DEFAULTS, ...options };
  const isAllowedAddress = options.isAllowedAddress || isPublicAddress;
  const deadline = Date.now() + timeoutMs;

  let url = parseTarget(normalizeShareLink(rawUrl));
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const result = await requestOnce(url, { isAllowedAddress, maxBytes, deadline });
    if (!result.redirect) {
      return {
        buffer: result.buffer,
        contentType: result.contentType,
        fileName: fileNameFrom(result.disposition, url),
        finalUrl: url.toString(),
      };
    }
    let next;
    try {
      next = new URL(result.redirect, url);
    } catch {
      throw new RemoteFileError("The link redirected somewhere invalid.", "invalid_url");
    }
    url = parseTarget(next.toString());
  }
  throw new RemoteFileError("The link redirected too many times.", "too_many_redirects");
}

module.exports = {
  fetchRemoteFile,
  normalizeShareLink,
  isPublicAddress,
  RemoteFileError,
};
