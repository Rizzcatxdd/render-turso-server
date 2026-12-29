var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/index.js
const PAGE = (await import("node:fs")).readFileSync(new URL("./a2f427eff833294854c8708b868c0f4e55a6b3a5-page.html", import.meta.url), "utf8");
const LOGO = (await import("node:fs")).readFileSync(new URL("./15deb579204cd9c2ddfa0014eefe09393dd41d27-logo.bin", import.meta.url));
const DOWNLOAD_PAGE = (await import("node:fs")).readFileSync(new URL("./06a7ace0b72a3786daa64c7470cc10ed82500cd1-download.html", import.meta.url), "utf8");
var CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS", "Access-Control-Allow-Headers": "Content-Type, Authorization" };
var PAGE_SIZE = 50;
var DURATIONS = { "1w": { label: "1\u9031\u9593", days: 7 }, "1m": { label: "1\u30F6\u6708", days: 30 }, "3m": { label: "3\u30F6\u6708", days: 90 }, lifetime: { label: "\u7121\u671F\u9650", days: null } };
var STATUS_LABELS = { active: "\u6709\u52B9", expired: "\u671F\u9650\u5207\u308C", revoked: "\u505C\u6B62\u4E2D" };
function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", "cache-control": "no-store", ...CORS } });
}
__name(json, "json");
function hexToBytes(h) {
  return new Uint8Array(h.match(/.{2}/g).map((b) => parseInt(b, 16)));
}
__name(hexToBytes, "hexToBytes");
function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
__name(toHex, "toHex");
function generateKey() {
  const seg = /* @__PURE__ */ __name(() => toHex(crypto.getRandomValues(new Uint8Array(2))).toUpperCase(), "seg");
  return `DKSD-${seg()}-${seg()}-${seg()}-${seg()}`;
}
__name(generateKey, "generateKey");
async function hashHwid(hwid) {
  return toHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(hwid))));
}
__name(hashHwid, "hashHwid");
function normKey(k) {
  return String(k || "").normalize("NFKC").toUpperCase().replace(/[^A-Z0-9-]/g, "");
}
__name(normKey, "normKey");
function statusOf(lic) {
  if (!lic.active) return "revoked";
  if (lic.expiresAt && new Date(lic.expiresAt) < /* @__PURE__ */ new Date()) return "expired";
  return "active";
}
__name(statusOf, "statusOf");
function rowToLic(r) {
  return { key: r.key, createdAt: r.created_at, expiresAt: r.expires_at, createdBy: r.created_by ? JSON.parse(r.created_by) : null, usedBy: r.used_by ? JSON.parse(r.used_by) : null, redeemedAt: r.redeemed_at, active: !!r.active, hwid: r.hwid, boundAt: r.bound_at, lastHwReset: r.last_hw_reset, note: r.note ?? null };
}
__name(rowToLic, "rowToLic");
async function getLic(env, key) {
  const r = await env.DB.prepare("SELECT * FROM licenses WHERE key = ?").bind(key).first();
  return r ? rowToLic(r) : null;
}
__name(getLic, "getLic");
function parseDuration(input) {
  if (typeof input !== "string") return null;
  let s = input.trim().normalize("NFKC").toLowerCase();
  if (!s) return null;
  if (DURATIONS[s]) return DURATIONS[s];
  s = s.replace(/\s+/g, "");
  if (/^(?:lifetime|permanent|無期限|永久)$/.test(s)) return DURATIONS.lifetime;
  const units = [
    ["years", 365, /^(?:years?|y|年)/],
    ["months", 30, /^(?:months?|mon|mo|m|ヶ月|か月|月)/],
    ["weeks", 7, /^(?:weeks?|w|週間?)/],
    ["days", 1, /^(?:days?|d|日)/],
    ["hours", 1 / 24, /^(?:hours?|hrs?|h|時間)/]
  ];
  let rest = s.replace(/^[+\-]/, "");
  const terms = [];
  let total = 0;
  while (rest.length && terms.length < 8) {
    const m = /^(\d{1,4})/.exec(rest);
    if (!m) return null;
    const value = Number(m[1]);
    rest = rest.slice(m[0].length);
    if (!value) return null;
    let hit = null;
    for (const u of units) {
      const um = u[2].exec(rest);
      if (um) { hit = u; rest = rest.slice(um[0].length); break; }
    }
    if (!hit) return null;
    total += value * hit[1];
    terms.push([hit[0], value]);
    rest = rest.replace(/^[+・,、]/, "");
  }
  if (rest.length || !terms.length || !(total > 0) || total > 3650) return null;
  const names = { years: "年", months: "ヶ月", weeks: "週間", days: "日", hours: "時間" };
  return { label: terms.map((t) => t[1] + names[t[0]]).join(""), days: total };
}
__name(parseDuration, "parseDuration");
function extendedExpiry(current, dur) {
  if (!dur.days) return null;
  const base = Math.max(Date.now(), new Date(current).getTime());
  return new Date(base + dur.days * 864e5).toISOString();
}
__name(extendedExpiry, "extendedExpiry");
var SESSION_MS = 7 * 864e5;
function sessionKey(env) {
  return crypto.subtle.importKey("raw", new TextEncoder().encode("session:" + env.AUTH_PASSWORD), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
__name(sessionKey, "sessionKey");
var OWNER_ID = "owner";
var ROLES = { viewer: { label: "\u95B2\u89A7\u306E\u307F", rank: 0 }, editor: { label: "\u767A\u884C\u3068\u5EF6\u9577", rank: 1 }, full: { label: "\u3059\u3079\u3066", rank: 2 } };
var isRole = /* @__PURE__ */ __name((r) => typeof r === "string" && Object.hasOwn(ROLES, r), "isRole");
var PBKDF2_ITERATIONS = 1e5;
var adminTable;
function ensureAdminTable(env) {
  return adminTable ??= env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS license_admins (id TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT NOT NULL, last_login TEXT)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS license_admin_devices (admin_id TEXT PRIMARY KEY, device TEXT NOT NULL, registered_at TEXT NOT NULL, ip TEXT)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS license_admin_discord (admin_id TEXT PRIMARY KEY, discord_id TEXT NOT NULL, username TEXT NOT NULL)")
  ]).then(() => env.DB.prepare("ALTER TABLE license_admins ADD COLUMN role TEXT NOT NULL DEFAULT 'full'").run().catch((e) => {
    if (!/duplicate column/i.test(String(e))) throw e;
  })).catch((e) => {
    adminTable = null;
    throw e;
  });
}
__name(ensureAdminTable, "ensureAdminTable");
async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  return toHex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(salt), iterations: PBKDF2_ITERATIONS }, key, 256));
}
__name(hashPassword, "hashPassword");
async function newCredentials(password) {
  const salt = toHex(crypto.getRandomValues(new Uint8Array(16)));
  return { salt, hash: await hashPassword(password, salt) };
}
__name(newCredentials, "newCredentials");
function passwordError(p) {
  return typeof p !== "string" || p.length < 10 || p.length > 128 ? "\u30D1\u30B9\u30EF\u30FC\u30C9\u306F10\u301C128\u6587\u5B57\u3067\u8A2D\u5B9A\u3057\u3066\u304F\u3060\u3055\u3044" : null;
}
__name(passwordError, "passwordError");
var normAdminId = /* @__PURE__ */ __name((id) => String(id ?? "").trim().toLowerCase(), "normAdminId");
async function currentDevice(req) {
  const secret = getCookie(req, "ds_device");
  return /^[0-9a-f]{64}$/.test(secret || "") ? { secret, hash: await hashHwid(secret) } : null;
}
__name(currentDevice, "currentDevice");
async function claimDevice(req, env, id, ip) {
  let device = await currentDevice(req);
  if (!device) {
    const secret = toHex(crypto.getRandomValues(new Uint8Array(32)));
    device = { secret, hash: await hashHwid(secret) };
  }
  const added = await env.DB.prepare("INSERT INTO license_admin_devices (admin_id, device, registered_at, ip) VALUES (?, ?, ?, ?) ON CONFLICT (admin_id) DO NOTHING").bind(id, device.hash, (/* @__PURE__ */ new Date()).toISOString(), ip).run();
  if (added.meta.changes) return { ...device, added: true };
  const row = await env.DB.prepare("SELECT device FROM license_admin_devices WHERE admin_id = ?").bind(id).first();
  return row?.device === device.hash ? device : null;
}
__name(claimDevice, "claimDevice");
async function signIn(env, rawId, password) {
  const id = normAdminId(rawId);
  if (!env.AUTH_PASSWORD || typeof password !== "string" || password.length > 128) return null;
  await ensureAdminTable(env);
  let version = "owner";
  if (id === OWNER_ID) {
    if (password !== env.AUTH_PASSWORD) return null;
  } else {
    const row = await env.DB.prepare("SELECT * FROM license_admins WHERE id = ?").bind(id).first();
    const hash = await hashPassword(password, row?.salt ?? "00".repeat(16));
    if (!row || hash !== row.hash) return null;
    version = row.salt;
  }
  return { id, version };
}
__name(signIn, "signIn");
async function checkAuth(req, env) {
  if (!env.AUTH_PASSWORD) return null;
  const s = await readSigned(env, "admin", /^Bearer (.+)$/.exec(req.headers.get("Authorization") || "")?.[1]);
  const device = await currentDevice(req);
  if (!s || !device) return null;
  await ensureAdminTable(env);
  const bound = await env.DB.prepare("SELECT device FROM license_admin_devices WHERE admin_id = ?").bind(s.id).first();
  if (bound?.device !== device.hash) return null;
  if (s.id === OWNER_ID) return { id: s.id, owner: true, role: "full" };
  const row = await env.DB.prepare("SELECT salt, role FROM license_admins WHERE id = ?").bind(s.id).first();
  return row && row.salt === s.version ? { id: s.id, owner: false, role: row.role } : null;
}
__name(checkAuth, "checkAuth");
function requiredRole(req, url) {
  if (req.method === "GET" && url.pathname !== "/admin/api/csv") return "viewer";
  if (req.method === "POST" && (url.pathname === "/admin/api/keygen" || url.pathname === "/admin/api/extend" || url.pathname === "/admin/api/shorten" || url.pathname.startsWith("/admin/api/note/"))) return "editor";
  return "full";
}
__name(requiredRole, "requiredRole");
var hasRole = /* @__PURE__ */ __name((admin, role) => (ROLES[admin.role]?.rank ?? 0) >= ROLES[role].rank, "hasRole");
var forbidden = /* @__PURE__ */ __name(() => json({ error: "\u3053\u306E\u64CD\u4F5C\u3092\u3059\u308B\u6A29\u9650\u304C\u3042\u308A\u307E\u305B\u3093" }, 403), "forbidden");
async function apiAdmins(req, env, url, logOk) {
  await ensureAdminTable(env);
  const m = /^\/admin\/api\/admins(?:\/([a-z0-9_.-]{3,32})(\/password|\/device|\/role)?)?$/.exec(url.pathname);
  if (!m) return json({ error: "Not found" }, 404);
  const [, id, action] = m;
  if (!id && req.method === "GET") {
    const { results } = await env.DB.prepare("SELECT a.id, a.role, a.created_at, a.last_login, d.registered_at AS device_at, d.ip AS device_ip, c.discord_id, c.username AS discord_name FROM license_admins a LEFT JOIN license_admin_devices d ON d.admin_id = a.id LEFT JOIN license_admin_discord c ON c.admin_id = a.id ORDER BY a.created_at").all();
    const owner = await env.DB.prepare("SELECT registered_at AS device_at, ip AS device_ip FROM license_admin_devices WHERE admin_id = ?").bind(OWNER_ID).first();
    return json({ admins: [{ id: OWNER_ID, owner: true, ...owner, ...await adminDiscord(env, OWNER_ID) }, ...results] });
  }
  if (!id && req.method === "POST") {
    const body = await req.json();
    const newId = normAdminId(body.id);
    if (!/^[a-z0-9_.-]{3,32}$/.test(newId)) return json({ error: "\u30E6\u30FC\u30B6\u30FCID\u306F\u534A\u89D2\u82F1\u6570\u5B57\u3068 _ . - \u306E3\u301C32\u6587\u5B57\u3067\u8A2D\u5B9A\u3057\u3066\u304F\u3060\u3055\u3044" }, 400);
    const bad = passwordError(body.password);
    if (bad) return json({ error: bad }, 400);
    if (newId === OWNER_ID || newId === "admin") return json({ error: "\u3053\u306E\u30E6\u30FC\u30B6\u30FCID\u306F\u4F7F\u7528\u3067\u304D\u307E\u305B\u3093" }, 400);
    if (!isRole(body.role)) return json({ error: "\u6A29\u9650\u3092\u9078\u629E\u3057\u3066\u304F\u3060\u3055\u3044" }, 400);
    const c = await newCredentials(body.password);
    const r = await env.DB.prepare("INSERT INTO license_admins (id, salt, hash, created_at, role) VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING").bind(newId, c.salt, c.hash, (/* @__PURE__ */ new Date()).toISOString(), body.role).run();
    if (!r.meta.changes) return json({ error: "\u3053\u306E\u30E6\u30FC\u30B6\u30FCID\u306F\u3059\u3067\u306B\u4F7F\u308F\u308C\u3066\u3044\u307E\u3059" }, 409);
    await env.DB.prepare("DELETE FROM license_admin_discord WHERE admin_id = ?").bind(newId).run().catch(() => {});
    return logOk(json({ id: newId }), { type: "admin_add", detail: newId });
  }
  if (action === "/device" && req.method === "DELETE") {
    const r = await env.DB.prepare("DELETE FROM license_admin_devices WHERE admin_id = ?").bind(id).run();
    if (!r.meta.changes) return json({ error: "\u767B\u9332\u3055\u308C\u305F\u7AEF\u672B\u304C\u3042\u308A\u307E\u305B\u3093" }, 404);
    return logOk(json({ id }), { type: "device_reset", detail: id });
  }
  if (action === "/role" && req.method === "POST") {
    const { role } = await req.json();
    if (!isRole(role)) return json({ error: "\u6A29\u9650\u3092\u9078\u629E\u3057\u3066\u304F\u3060\u3055\u3044" }, 400);
    const r = await env.DB.prepare("UPDATE license_admins SET role = ? WHERE id = ?").bind(role, id).run();
    if (!r.meta.changes) return json({ error: "\u7BA1\u7406\u8005\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
    return logOk(json({ id, role }), { type: "admin_role", detail: id + " \u2192 " + ROLES[role].label });
  }
  if (action === "/password" && req.method === "POST") {
    const { password } = await req.json();
    const bad = passwordError(password);
    if (bad) return json({ error: bad }, 400);
    const c = await newCredentials(password);
    const r = await env.DB.prepare("UPDATE license_admins SET salt = ?, hash = ? WHERE id = ?").bind(c.salt, c.hash, id).run();
    if (!r.meta.changes) return json({ error: "\u7BA1\u7406\u8005\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
    return logOk(json({ id }), { type: "admin_password", detail: id });
  }
  if (id && !action && req.method === "DELETE") {
    const [r] = await env.DB.batch([env.DB.prepare("DELETE FROM license_admins WHERE id = ?").bind(id), env.DB.prepare("DELETE FROM license_admin_devices WHERE admin_id = ? AND admin_id <> ?").bind(id, OWNER_ID)]);
    // Keep license_admin_discord so past admin_add/admin_delete logs can still resolve the target's Discord icon.
    if (!r.meta.changes) return json({ error: "\u7BA1\u7406\u8005\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
    return logOk(json({ id }), { type: "admin_delete", detail: id });
  }
  return json({ error: "Not found" }, 404);
}
__name(apiAdmins, "apiAdmins");
var logTable;
function ensureLogTable(env) {
  return logTable ??= env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS license_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, type TEXT NOT NULL, key TEXT, user TEXT, ip TEXT, detail TEXT)"),
    env.DB.prepare("CREATE INDEX IF NOT EXISTS license_logs_key ON license_logs (key, type, at)")
  ]).catch((e) => {
    logTable = null;
    throw e;
  });
}
__name(ensureLogTable, "ensureLogTable");
var memLogs = [];
var memLogSeq = -1;
async function writeLogs(env, rows) {
  const at = (/* @__PURE__ */ new Date()).toISOString();
  try {
    await ensureLogTable(env);
    await env.DB.batch(rows.map((r) => env.DB.prepare("INSERT INTO license_logs (at, type, key, user, ip, detail) VALUES (?, ?, ?, ?, ?, ?)").bind(at, r.type, r.key ?? null, r.user ?? null, r.ip ?? null, r.detail ?? null)));
  } catch (e) {
    console.error("log write failed (memory fallback)", e);
    for (const r of rows) {
      memLogs.push({ id: memLogSeq--, at, type: r.type, key: r.key ?? null, user: r.user ?? null, ip: r.ip ?? null, detail: r.detail ?? null });
    }
    if (memLogs.length > 300) memLogs.splice(0, memLogs.length - 300);
  }
}
__name(writeLogs, "writeLogs");
var presenceTable;
function ensurePresenceTable(env) {
  return presenceTable ??= (async () => {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS license_presence (key TEXT PRIMARY KEY, at TEXT NOT NULL, ip TEXT, online INTEGER NOT NULL DEFAULT 1, session_id TEXT)").run();
    try {
      await env.DB.prepare("ALTER TABLE license_presence ADD COLUMN online INTEGER NOT NULL DEFAULT 1").run();
    } catch (e) {
    }
    try {
      await env.DB.prepare("ALTER TABLE license_presence ADD COLUMN session_id TEXT").run();
    } catch (e) {
    }
  })().catch((e) => {
    presenceTable = null;
    throw e;
  });
}
__name(ensurePresenceTable, "ensurePresenceTable");
var hbTables;
function ensureHeartbeatTables(env) {
  return hbTables ??= (async () => {
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS license_device_secrets (key TEXT PRIMARY KEY, hwid TEXT NOT NULL, secret TEXT NOT NULL, created_at TEXT NOT NULL)").run();
    await env.DB.prepare("CREATE TABLE IF NOT EXISTS license_challenges (key TEXT PRIMARY KEY, nonce TEXT NOT NULL, expires_at TEXT NOT NULL, session_id TEXT)").run();
    try {
      await env.DB.prepare("ALTER TABLE license_challenges ADD COLUMN session_id TEXT").run();
    } catch (e) {
    }
  })().catch((e) => {
    hbTables = null;
    throw e;
  });
}
__name(ensureHeartbeatTables, "ensureHeartbeatTables");
// Rate limiting is isolate-local and in-memory: every request used to write
// two rows to D1 license_rate, which burned the daily D1 row-write quota on
// heartbeats alone and took /api/activate down with a D1_ERROR 500.
var memRate = /* @__PURE__ */ new Map();
async function hitRateLimit(env, bucket, limit, windowMs) {
  const now = Date.now();
  const since = now - windowMs;
  let arr = memRate.get(bucket);
  if (!arr) {
    arr = [];
    memRate.set(bucket, arr);
  }
  let i = 0;
  while (i < arr.length && arr[i] < since) i++;
  if (i) arr.splice(0, i);
  if (arr.length >= limit) {
    return Math.max(1, Math.ceil((windowMs - (now - arr[0])) / 1e3));
  }
  arr.push(now);
  if (memRate.size > 5000) {
    for (const [k, v] of memRate) {
      if (!v.length || v[v.length - 1] < since) memRate.delete(k);
    }
    if (memRate.size > 5000) memRate.clear();
  }
  return 0;
}
__name(hitRateLimit, "hitRateLimit");
function tooMany(retry) {
  const r = json({ success: false, message: "\u30EA\u30AF\u30A8\u30B9\u30C8\u304C\u591A\u3059\u304E\u307E\u3059\u3002\u3057\u3070\u3089\u304F\u5F85\u3063\u3066\u304B\u3089\u518D\u5EA6\u304A\u8A66\u3057\u304F\u3060\u3055\u3044" }, 429);
  r.headers.set("retry-after", String(retry || 60));
  return r;
}
__name(tooMany, "tooMany");
// Isolate-local mirrors of the heartbeat tables. D1 is still written when the
// quota allows it, but a D1 row-write failure (daily limit) falls back to
// these so heartbeat and activation keep working instead of returning 500.
var memSecrets = /* @__PURE__ */ new Map();
var memChallenges = /* @__PURE__ */ new Map();
var memPresence = /* @__PURE__ */ new Map();
var CHALLENGE_BUCKET_MS = 6e4;
// Deterministic secret used only when D1 cannot store the random device
// secret (daily row-write quota). Same inputs -> same secret on every isolate.
async function fallbackSecret(env, key, hashed) {
  return hmacHex(String(env.AUTH_PASSWORD || "darkside-heartbeat-fallback"), "device|" + key + "|" + hashed);
}
__name(fallbackSecret, "fallbackSecret");
// Nonce is derived from (secret, key, hwidHash, sessionId, 60s bucket) instead
// of being random state. It is valid for the current and previous bucket, so
// a heartbeat that lands on any isolate validates without a stored challenge.
async function challengeNonce(secret, key, hashed, sessionId, bucket) {
  return hmacHex(secret, "nonce|" + key + "|" + hashed + "|" + sessionId + "|" + bucket);
}
__name(challengeNonce, "challengeNonce");
async function issueChallenge(env, key, hashed, secret, sessionId) {
  const bucket = Math.floor(Date.now() / CHALLENGE_BUCKET_MS);
  const nonce = await challengeNonce(secret, key, hashed, sessionId, bucket);
  const exp = new Date((bucket + 2) * CHALLENGE_BUCKET_MS).toISOString();
  memChallenges.set(key, { nonce, expires_at: exp, session_id: sessionId || null });
  // Stateless: no D1 row write per heartbeat. Nonce is derived from the 60s bucket.
  return nonce;
}
__name(issueChallenge, "issueChallenge");
async function hmacHex(secretHex, data) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secretHex), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(data)));
  return [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}
__name(hmacHex, "hmacHex");
function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
__name(timingSafeEqualHex, "timingSafeEqualHex");
async function handleHeartbeatInit(req, env) {
  let body;
  try {
    body = await req.json();
  } catch {
    return json({ success: false, message: "invalid json" }, 400);
  }
  const key = normKey(body.key);
  const hwid = String(body.hwid || "");
  if (!key || !hwid) return json({ success: false, message: "key and hwid required" }, 400);
  const ipInit = req.headers.get("CF-Connecting-IP") || "unknown";
  const rlIp = await hitRateLimit(env, "hbi:ip:" + ipInit, 30, 6e4);
  if (rlIp) return tooMany(rlIp);
  const rlKey = await hitRateLimit(env, "hbi:key:" + key, 10, 6e4);
  if (rlKey) return tooMany(rlKey);
  const lic = await getLic(env, key);
  if (!lic || statusOf(lic) !== "active") return json({ success: false, message: "inactive" }, 403);
  const hashed = await hashHwid(hwid);
  if (lic.hwid !== hashed) return json({ success: false, message: "hwid mismatch" }, 403);
  try {
    await ensureHeartbeatTables(env);
  } catch (e) {
    console.error("heartbeat tables unavailable", e);
  }
  try {
    await ensurePresenceTable(env);
  } catch (e) {
    console.error("presence table unavailable", e);
  }
  let pres = memPresence.get(key) || null;
  if (!pres) {
    try {
      pres = await env.DB.prepare("SELECT session_id, at, online FROM license_presence WHERE key = ?").bind(key).first();
    } catch (e) {
      pres = null;
    }
  }
  const active = !!pres && pres.online !== 0 && !!pres.session_id && Date.now() - new Date(pres.at).getTime() < 3e4;
  const reqSidRaw = typeof body.sessionId === "string" ? body.sessionId : "";
  const reqSid = /^[0-9a-f]{16,64}$/.test(reqSidRaw) ? reqSidRaw : "";
  let sessionId;
  if (active) {
    if (reqSid && reqSid === pres.session_id) {
      sessionId = reqSid;
    } else {
      const busy = json({ success: false, message: "\u4ED6\u306E\u7AEF\u672B\u3067\u4F7F\u7528\u4E2D\u3067\u3059\u3002\u3057\u3070\u3089\u304F\u3057\u3066\u304B\u3089\u518D\u5EA6\u304A\u8A66\u3057\u304F\u3060\u3055\u3044", busy: true }, 409);
      busy.headers.set("retry-after", "30");
      return busy;
    }
  } else {
    sessionId = reqSid || toHex(crypto.getRandomValues(new Uint8Array(16)));
  }
  let row = memSecrets.get(key) || null;
  if (!row) {
    try {
      row = await env.DB.prepare("SELECT secret, hwid FROM license_device_secrets WHERE key = ?").bind(key).first();
    } catch (e) {
      row = null;
    }
  }
  let secret;
  if (!row || row.hwid !== hashed) {
    secret = toHex(crypto.getRandomValues(new Uint8Array(32)));
    let stored = false;
    try {
      await env.DB.prepare("INSERT INTO license_device_secrets (key, hwid, secret, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(key) DO UPDATE SET hwid = excluded.hwid, secret = excluded.secret, created_at = excluded.created_at").bind(key, hashed, secret, (/* @__PURE__ */ new Date()).toISOString()).run();
      stored = true;
    } catch (e) {
      console.error("device secret write failed (derived secret fallback)", e);
    }
    // Not stored in D1 -> use the deterministic secret so heartbeats on any
    // isolate derive the same value without a shared row.
    if (!stored) secret = await fallbackSecret(env, key, hashed);
    memSecrets.set(key, { hwid: hashed, secret });
  } else {
    secret = row.secret;
    memSecrets.set(key, { hwid: row.hwid, secret: row.secret });
  }
  memPresence.set(key, { session_id: sessionId, at: (/* @__PURE__ */ new Date()).toISOString(), online: 1 });
  const nonce = await issueChallenge(env, key, hashed, secret, sessionId);
  return json({ success: true, secret, nonce, sessionId, expiresAt: lic.expiresAt });
}
__name(handleHeartbeatInit, "handleHeartbeatInit");
async function handleHeartbeat(req, env) {
  let body;
  try {
    body = await req.json();
  } catch {
    return json({ success: false, message: "invalid json" }, 400);
  }
  const key = normKey(body.key);
  const hwid = String(body.hwid || "");
  const nonce = String(body.nonce || "");
  const mac = String(body.mac || "").toLowerCase();
  const sessionId = String(body.sessionId || "");
  if (!key || !hwid || !nonce || !/^[0-9a-f]{64}$/.test(mac) || !/^[0-9a-f]{16,64}$/.test(sessionId)) return json({ success: false, message: "key, hwid, nonce, sessionId and mac required" }, 400);
  const ip = req.headers.get("CF-Connecting-IP") || "unknown";
  const rlIp = await hitRateLimit(env, "hb:ip:" + ip, 120, 6e4);
  if (rlIp) return tooMany(rlIp);
  const rlKey = await hitRateLimit(env, "hb:key:" + key, 24, 6e4);
  if (rlKey) return tooMany(rlKey);
  const fail = async (message, status = 403, markOffline = true) => {
    if (markOffline) {
      await ensurePresenceTable(env);
      await env.DB.prepare("UPDATE license_presence SET online = 0 WHERE key = ?").bind(key).run().catch(() => {});
    }
    return json({ success: false, message }, status);
  };
  const lic = await getLic(env, key);
  if (!lic || statusOf(lic) !== "active") return fail("inactive");
  const hashed = await hashHwid(hwid);
  if (lic.hwid !== hashed) return fail("hwid mismatch");
  try {
    await ensureHeartbeatTables(env);
  } catch (e) {
    console.error("heartbeat tables unavailable", e);
  }
  let ds = memSecrets.get(key) || null;
  if (!ds) {
    try {
      ds = await env.DB.prepare("SELECT secret, hwid FROM license_device_secrets WHERE key = ?").bind(key).first();
    } catch (e) {
      ds = null;
    }
  }
  if (!ds || ds.hwid !== hashed) {
    // D1 row absent (write quota blocked the init persist): derive.
    ds = { hwid: hashed, secret: await fallbackSecret(env, key, hashed) };
  }
  let challengeOk = false;
  let pres = memPresence.get(key) || null;
  if (!pres) {
    try {
      pres = await env.DB.prepare("SELECT session_id, at, online FROM license_presence WHERE key = ?").bind(key).first();
    } catch (e) {
      pres = null;
    }
  }
  if (pres && pres.online !== 0 && pres.session_id && pres.session_id !== sessionId) return fail("session mismatch", 409, false);
  const bucket = Math.floor(Date.now() / CHALLENGE_BUCKET_MS);
  for (const b of [bucket, bucket - 1]) {
    const derived = await challengeNonce(ds.secret, key, hashed, sessionId, b);
    if (timingSafeEqualHex(derived, nonce)) {
      challengeOk = true;
      break;
    }
  }
  if (!challengeOk) return fail("challenge expired");
  const expect = await hmacHex(ds.secret, key + "|" + hwid + "|" + nonce);
  if (!timingSafeEqualHex(expect, mac)) return fail("invalid signature");
  const nextNonce = await issueChallenge(env, key, hashed, ds.secret, sessionId);
  memPresence.set(key, { session_id: sessionId, at: (/* @__PURE__ */ new Date()).toISOString(), online: 1 });
  try {
    await ensurePresenceTable(env);
    await env.DB.prepare("INSERT INTO license_presence (key, at, ip, online, session_id) VALUES (?, ?, ?, 1, ?) ON CONFLICT(key) DO UPDATE SET at = excluded.at, ip = excluded.ip, online = 1, session_id = excluded.session_id").bind(key, (/* @__PURE__ */ new Date()).toISOString(), ip, sessionId).run();
  } catch (e) {
    console.error("presence write failed (memory fallback)", e);
  }
  return json({ success: true, expiresAt: lic.expiresAt, nonce: nextNonce, sessionId });
}
__name(handleHeartbeat, "handleHeartbeat");
async function handleOffline(req, env) {
  let body;
  try {
    body = await req.json();
  } catch {
    return json({ success: false, message: "invalid json" }, 400);
  }
  const key = normKey(body.key);
  const hwid = String(body.hwid || "");
  if (!key || !hwid) return json({ success: false, message: "key and hwid required" }, 400);
  const lic = await getLic(env, key);
  if (!lic) return json({ success: false, message: "inactive" }, 403);
  const hashed = await hashHwid(hwid);
  if (lic.hwid !== hashed) return json({ success: false, message: "hwid mismatch" }, 403);
  const ip = req.headers.get("CF-Connecting-IP") || "unknown";
  memPresence.set(key, { session_id: null, at: (/* @__PURE__ */ new Date()).toISOString(), online: 0 });
  try {
    await ensurePresenceTable(env);
    await env.DB.prepare("INSERT INTO license_presence (key, at, ip, online, session_id) VALUES (?, ?, ?, 0, NULL) ON CONFLICT(key) DO UPDATE SET at = excluded.at, ip = excluded.ip, online = 0, session_id = NULL").bind(key, (/* @__PURE__ */ new Date()).toISOString(), ip).run();
  } catch (e) {
    console.error("presence offline write failed (memory fallback)", e);
  }
  return json({ success: true });
}
__name(handleOffline, "handleOffline");
var MAX_FAILED_LOGINS = 10;
async function loginBlocked(env, ip) {
  await ensureLogTable(env);
  const r = await env.DB.prepare("SELECT COUNT(*) AS c FROM license_logs WHERE type = 'login_fail' AND ip = ? AND at > ?").bind(ip, new Date(Date.now() - 9e5).toISOString()).first();
  return r.c >= MAX_FAILED_LOGINS;
}
__name(loginBlocked, "loginBlocked");
async function identityMaps(env, keys) {
  const clean = [...new Set((keys || []).filter(Boolean))];
  const licMap = {};
  if (clean.length) {
    const ph = clean.map(() => "?").join(",");
    const { results } = await env.DB.prepare(`SELECT key, used_by, created_by FROM licenses WHERE key IN (${ph})`).bind(...clean).all();
    for (const r of results) {
      let usedBy = null, createdBy = null;
      try { usedBy = r.used_by ? JSON.parse(r.used_by) : null; } catch {}
      try { createdBy = r.created_by ? JSON.parse(r.created_by) : null; } catch {}
      licMap[r.key] = { usedBy, createdBy };
    }
    const { results: kg } = await env.DB.prepare(`SELECT key, MAX(user) AS user FROM license_logs WHERE type = 'keygen' AND key IN (${ph}) GROUP BY key`).bind(...clean).all();
    for (const r of kg) if (licMap[r.key] && !licMap[r.key].createdBy && r.user) licMap[r.key].createdBy = { id: r.user, username: r.user };
  }
  await ensureAdminTable(env);
  const { results: links } = await env.DB.prepare("SELECT admin_id, discord_id, username FROM license_admin_discord").all();
  const adminMap = Object.fromEntries(links.map((l) => [l.admin_id, { discordId: l.discord_id, username: l.username }]));
  return { licMap, adminMap };
}
__name(identityMaps, "identityMaps");
function resolveIdentity(user, key, maps) {
  if (user && maps.adminMap[user]) {
    const a = maps.adminMap[user];
    return { name: a.username || user, username: a.username || user, discordId: a.discordId };
  }
  const lic = key ? maps.licMap[key] : null;
  const used = lic?.usedBy;
  if (used && used.id && (!user || used.username === user)) return { name: used.username, username: used.username, discordId: used.id };
  if (used && used.username && !user) return { name: used.username, username: used.username, discordId: null };
  return user ? { name: user, username: user, discordId: null } : null;
}
__name(resolveIdentity, "resolveIdentity");
function resolveIssuer(key, maps) {
  const created = key ? maps.licMap[key]?.createdBy : null;
  if (!created) return null;
  const id = created.id || created.username;
  if (maps.adminMap[id]) {
    const a = maps.adminMap[id];
    return { name: a.username || id, username: a.username || id, discordId: a.discordId };
  }
  return { name: created.username || id, username: created.username || id, discordId: /^\d{15,21}$/.test(id) ? id : null };
}
__name(resolveIssuer, "resolveIssuer");
async function apiLogs(env, url) {
  await ensureLogTable(env);
  await ensureAdminTable(env);
  const where = [], binds = [];
  const type = url.searchParams.get("type"), q = url.searchParams.get("q"), before = Number(url.searchParams.get("before"));
  if (type) {
    where.push("type = ?");
    binds.push(type);
  }
  if (q) {
    const matchDiscord = /^\d{15,21}$/.test(q) ? ` OR user IN (SELECT admin_id FROM license_admin_discord WHERE discord_id = ? OR username LIKE ?) OR key IN (SELECT key FROM licenses WHERE json_valid(used_by) AND (CAST(json_extract(used_by, '$.id') AS TEXT) = ? OR json_extract(used_by, '$.username') LIKE ?))` : "";
    where.push("(key LIKE ? OR user LIKE ? OR ip LIKE ? OR detail LIKE ?" + matchDiscord + ")");
    binds.push(...Array(4).fill("%" + q + "%"));
    if (matchDiscord) binds.push(q, "%" + q + "%", q, "%" + q + "%");
  }
  if (before) {
    where.push("id < ?");
    binds.push(before);
  }
  const { results } = await env.DB.prepare("SELECT * FROM license_logs " + (where.length ? "WHERE " + where.join(" AND ") : "") + " ORDER BY id DESC LIMIT 101").bind(...binds).all();
  const mem = memLogs.filter((l) => (!type || l.type === type) && (!q || [l.key, l.user, l.ip, l.detail].some((v) => String(v || "").includes(q))) && (!before || l.id < before)).slice().reverse();
  const combined = [...mem, ...results].sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime() || (b.id || 0) - (a.id || 0));
  const maps = await identityMaps(env, combined.map((r) => r.key));
  const ADMIN_TARGET_TYPES = /* @__PURE__ */ new Set(["admin_add", "admin_delete", "admin_password", "admin_role", "device_reset"]);
  const logs = combined.slice(0, 100).map((l) => {
    const actorInfo = resolveIdentity(l.user, l.key, maps);
    const actorIsAdmin = !!(l.user && maps.adminMap[l.user]);
    const used = l.key ? maps.licMap[l.key]?.usedBy : null;
    const targetInfo = used && used.id ? { name: used.username, username: used.username, discordId: used.id } : null;
    let adminTargetInfo = null;
    let targetName = null;
    if (!l.key && ADMIN_TARGET_TYPES.has(l.type) && l.detail) {
      targetName = String(l.detail).split(/\s+/)[0] || null;
      if (targetName) {
        const am = maps.adminMap[targetName];
        adminTargetInfo = am ? { name: am.username || targetName, username: am.username || targetName, discordId: am.discordId } : { name: targetName, username: targetName, discordId: /^\d{15,21}$/.test(targetName) ? targetName : null };
      }
    }
    const userInfo = adminTargetInfo || targetInfo || actorInfo;
    const issuer = actorIsAdmin ? actorInfo : resolveIssuer(l.key, maps);
    return { ...l, userInfo, issuer, targetName };
  });
  return json({ logs, more: combined.length > 100 });
}
__name(apiLogs, "apiLogs");
async function sendWebhook(env, title, color, fields) {
  if (!env.WEBHOOK_URL) return;
  const embed = { title, color, fields, timestamp: (/* @__PURE__ */ new Date()).toISOString() };
  try {
    await fetch(env.WEBHOOK_URL, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ embeds: [embed] }) });
  } catch {
  }
}
__name(sendWebhook, "sendWebhook");
var MAX_NOTE = 500;
var NOTE_COLUMN = "(SELECT note FROM license_notes n WHERE n.key = licenses.key) AS note";
var noteTable;
function ensureNoteTable(env) {
  return noteTable ??= env.DB.prepare("CREATE TABLE IF NOT EXISTS license_notes (key TEXT PRIMARY KEY, note TEXT NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT NOT NULL)").run().catch((e) => {
    noteTable = null;
    throw e;
  });
}
__name(ensureNoteTable, "ensureNoteTable");
async function apiNote(env, key, body, admin) {
  if (typeof body?.note !== "string") return json({ error: "\u30E1\u30E2\u3092\u5165\u529B\u3057\u3066\u304F\u3060\u3055\u3044" }, 400);
  const note = body.note.trim();
  if (note.length > MAX_NOTE) return json({ error: "\u30E1\u30E2\u306F" + MAX_NOTE + "\u6587\u5B57\u307E\u3067\u3067\u3059" }, 400);
  if (!await getLic(env, key)) return json({ error: "\u30AD\u30FC\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
  await ensureNoteTable(env);
  if (note) await env.DB.prepare("INSERT INTO license_notes (key, note, updated_at, updated_by) VALUES (?, ?, ?, ?) ON CONFLICT (key) DO UPDATE SET note = excluded.note, updated_at = excluded.updated_at, updated_by = excluded.updated_by").bind(key, note, (/* @__PURE__ */ new Date()).toISOString(), admin.id).run();
  else await env.DB.prepare("DELETE FROM license_notes WHERE key = ?").bind(key).run();
  return json({ key, note: note || null });
}
__name(apiNote, "apiNote");
async function apiList(env, url) {
  await ensureNoteTable(env);
  const page = Number(url.searchParams.get("page") || 0);
  const search = url.searchParams.get("q") || "";
  const status = url.searchParams.get("status") || "";
  const now = (/* @__PURE__ */ new Date()).toISOString();
  let where = [], binds = [];
  if (search) {
    where.push("(key LIKE ? OR used_by LIKE ? OR key IN (SELECT key FROM license_notes WHERE note LIKE ?))");
    binds.push(...Array(3).fill(`%${search}%`));
  }
  const whereClause = where.length ? "WHERE " + where.join(" AND ") : "";
  const countRow = await env.DB.prepare(`SELECT COUNT(*) AS total FROM licenses ${whereClause}`).bind(...binds).first();
  const total = countRow.total;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const p = Math.min(Math.max(page, 0), pages - 1);
  const { results } = await env.DB.prepare(`SELECT *, ${NOTE_COLUMN} FROM licenses ${whereClause} ORDER BY created_at DESC LIMIT ? OFFSET ?`).bind(...binds, PAGE_SIZE, p * PAGE_SIZE).all();
  let licenses = results.map(rowToLic).map((lic) => ({ ...lic, status: statusOf(lic) }));
  if (status) licenses = licenses.filter((l) => l.status === status);
  if (licenses.length) {
    const keys = licenses.map((l) => l.key);
    const { results: vRows } = await env.DB.prepare(`SELECT key, COUNT(*) AS c, COUNT(DISTINCT hwid) AS d, MAX(at) AS last FROM violations WHERE key IN (${keys.map(() => "?").join(",")}) GROUP BY key`).bind(...keys).all();
    const vMap = Object.fromEntries(vRows.map((r) => [r.key, r]));
    licenses = licenses.map((l) => ({ ...l, violations: vMap[l.key] || null }));
  }
  const stats = await env.DB.prepare(`SELECT COUNT(*) AS total, SUM(CASE WHEN active = 0 THEN 1 ELSE 0 END) AS revoked, SUM(CASE WHEN active = 1 AND expires_at IS NOT NULL AND expires_at < ? THEN 1 ELSE 0 END) AS expired FROM licenses`).bind(now).first();
  return json({ licenses, page: p, pages, total, stats: { total: stats.total, active: stats.total - (stats.revoked || 0) - (stats.expired || 0), expired: stats.expired || 0, revoked: stats.revoked || 0 } });
}
__name(apiList, "apiList");
var LIVE_ONLINE_MS = 25 * 1e3;
async function apiLive(env) {
  await ensureLogTable(env);
  await ensurePresenceTable(env);
  const now = Date.now();
  const { results: lics } = await env.DB.prepare("SELECT key, used_by, bound_at, expires_at FROM licenses WHERE hwid IS NOT NULL AND active = 1").all();
  const { results: acts } = await env.DB.prepare("SELECT key, MAX(at) AS at, ip, type FROM license_logs WHERE type IN ('auth', 'hwid_lock', 'download') AND key IS NOT NULL GROUP BY key").all();
  const { results: pres } = await env.DB.prepare("SELECT key, at, ip, COALESCE(online, 1) AS online FROM license_presence").all();
  const actMap = Object.fromEntries(acts.map((a) => [a.key, a]));
  const presMap = Object.fromEntries(pres.map((p) => [p.key, p]));
  for (const [k, v] of memPresence) {
    if (!v) continue;
    const cur = presMap[k];
    if (!cur || new Date(v.at) >= new Date(cur.at)) presMap[k] = v;
  }
  const sessions = lics.map((l) => {
    const used = l.used_by ? JSON.parse(l.used_by) : null;
    const a = actMap[l.key];
    const p = presMap[l.key];
    const baseAt = a ? a.at : l.bound_at;
    const usePresence = !!p && (!baseAt || new Date(p.at) >= new Date(baseAt));
    const at = usePresence ? p.at : baseAt;
    const fresh = at ? now - new Date(at).getTime() <= LIVE_ONLINE_MS : false;
    const notExpired = !l.expires_at || new Date(l.expires_at).getTime() > now;
    return {
      key: l.key,
      discordId: used ? used.id : null,
      user: used ? used.username : null,
      ip: usePresence ? p.ip : a ? a.ip : null,
      type: usePresence ? "heartbeat" : a ? a.type : "bound",
      at,
      online: usePresence ? !!p && p.online !== 0 && fresh && notExpired : false
    };
  });
  sessions.sort((x, y) => y.online - x.online || new Date(y.at || 0) - new Date(x.at || 0));
  return json({ sessions: sessions.slice(0, 100), now, onlineMin: LIVE_ONLINE_MS / 6e4, onlineSec: Math.round(LIVE_ONLINE_MS / 1e3) });
}
__name(apiLive, "apiLive");
async function apiDashboard(env) {
  const now = (/* @__PURE__ */ new Date()).toISOString();
  const stats = await env.DB.prepare(`SELECT COUNT(*) AS total, SUM(CASE WHEN active = 0 THEN 1 ELSE 0 END) AS revoked, SUM(CASE WHEN active = 1 AND expires_at IS NOT NULL AND expires_at < ? THEN 1 ELSE 0 END) AS expired, SUM(CASE WHEN hwid IS NOT NULL THEN 1 ELSE 0 END) AS bound, SUM(CASE WHEN hwid IS NULL AND active = 1 THEN 1 ELSE 0 END) AS unused FROM licenses`).bind(now).first();
  const h24 = new Date(Date.now() - 864e5).toISOString();
  const expiring = await env.DB.prepare("SELECT COUNT(*) AS c FROM licenses WHERE expires_at IS NOT NULL AND expires_at > ? AND expires_at < ? AND active = 1").bind(now, new Date(Date.now() + 864e5).toISOString()).first();
  const activated24h = await env.DB.prepare("SELECT COUNT(*) AS c FROM licenses WHERE bound_at IS NOT NULL AND bound_at > ?").bind(h24).first();
  const violations24h = await env.DB.prepare("SELECT COUNT(*) AS c FROM violations WHERE at > ?").bind(h24).first();
  await ensureLogTable(env);
  const recentLogs = await env.DB.prepare("SELECT * FROM license_logs ORDER BY id DESC LIMIT 10").all();
  const recentLicenses = await env.DB.prepare("SELECT * FROM licenses WHERE key NOT IN (SELECT key FROM license_logs WHERE type = 'keygen' AND key IS NOT NULL) ORDER BY created_at DESC LIMIT 5").all();
  const recentViolations = await env.DB.prepare("SELECT * FROM violations ORDER BY id DESC LIMIT 5").all();
  return json({
    stats: {
      total: stats.total,
      active: stats.total - (stats.revoked || 0) - (stats.expired || 0),
      expired: stats.expired || 0,
      revoked: stats.revoked || 0,
      bound: stats.bound || 0,
      unused: stats.unused || 0,
      expiring24h: expiring.c || 0,
      activated24h: activated24h.c || 0,
      violations24h: violations24h.c || 0
    },
    recentLicenses: recentLicenses.results.map(rowToLic),
    recentViolations: recentViolations.results,
    recentLogs: [...memLogs.slice().reverse(), ...recentLogs.results].sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime()).slice(0, 10)
  });
}
__name(apiDashboard, "apiDashboard");
async function apiKeygen(env, body, log, actor) {
  const dur = DURATIONS[body.period];
  if (!dur) return json({ error: "Invalid period" }, 400);
  const now = (/* @__PURE__ */ new Date()).toISOString();
  const exp = dur.days ? new Date(Date.now() + dur.days * 864e5).toISOString() : null;
  const createdBy = actor ? JSON.stringify({ id: actor, username: actor }) : null;
  const keys = [];
  for (let i = 0; i < Math.min(body.count || 1, 50); i++) {
    const k = generateKey();
    await env.DB.prepare("INSERT INTO licenses (key, created_at, expires_at, created_by, used_by, redeemed_at, active) VALUES (?, ?, ?, ?, ?, ?, 1)").bind(k, now, exp, createdBy, null, null).run();
    keys.push(k);
  }
  log(...keys.map((key) => ({ type: "keygen", key, detail: dur.label })));
  sendWebhook(env, "Keys Generated", 65280, [{ name: "Count", value: `${keys.length}` }, { name: "Duration", value: dur.label }]);
  return json({ keys, duration: dur.label, expiresAt: exp });
}
__name(apiKeygen, "apiKeygen");
async function apiVerify(env, key) {
  const lic = await getLic(env, key);
  if (!lic) return json({ error: "\u30AD\u30FC\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
  const { results: vRows } = await env.DB.prepare("SELECT * FROM violations WHERE key = ? ORDER BY id DESC LIMIT 10").bind(key).all();
  await ensureNoteTable(env);
  const note = await env.DB.prepare("SELECT note, updated_at AS noteAt, updated_by AS noteBy FROM license_notes WHERE key = ?").bind(key).first();
  await ensureLogTable(env);
  const { results: resets } = await env.DB.prepare("SELECT at, user, detail FROM license_logs WHERE key = ? AND type = 'hwreset' ORDER BY id DESC LIMIT 20").bind(key).all();
  const maps = await identityMaps(env, [key]);
  return json({ ...lic, ...note, status: statusOf(lic), violations: vRows, resets, issuer: resolveIssuer(key, maps) });
}
__name(apiVerify, "apiVerify");
async function apiExtend(env, body) {
  const dur = parseDuration(body.period);
  if (!dur) return json({ error: "\u671F\u9593\u306E\u6307\u5B9A\u304C\u6B63\u3057\u304F\u3042\u308A\u307E\u305B\u3093\uFF08\u4F8B: +3d, +12h, +2w, +1m, +1m2d\uFF09" }, 400);
  if (body.key === "ALL") {
    const { results } = await env.DB.prepare("SELECT key, expires_at FROM licenses WHERE expires_at IS NOT NULL").all();
    if (results.length) await env.DB.batch(results.map((r) => env.DB.prepare("UPDATE licenses SET expires_at = ? WHERE key = ?").bind(extendedExpiry(r.expires_at, dur), r.key)));
    sendWebhook(env, "All Keys Extended", 45300, [{ name: "Extension", value: dur.label }, { name: "Count", value: `${results.length}` }]);
    return json({ extended: results.length, duration: dur.label });
  }
  const key = normKey(body.key);
  const lic = await getLic(env, key);
  if (!lic) return json({ error: "\u30AD\u30FC\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
  if (!lic.expiresAt) return json({ error: "\u65E2\u306B\u7121\u671F\u9650\u3067\u3059" }, 400);
  const newExp = extendedExpiry(lic.expiresAt, dur);
  await env.DB.prepare("UPDATE licenses SET expires_at = ? WHERE key = ?").bind(newExp, key).run();
  sendWebhook(env, "Key Extended", 45300, [{ name: "Key", value: `\`${key}\`` }, { name: "Extension", value: dur.label }]);
  return json({ key, oldExpiry: lic.expiresAt, newExpiry: newExp, duration: dur.label });
}
__name(apiExtend, "apiExtend");
async function apiShorten(env, body) {
  const dur = parseDuration(body.period);
  if (!dur || !dur.days) return json({ error: "\u77ED\u7E2E\u671F\u9593\u306E\u6307\u5B9A\u304C\u6B63\u3057\u304F\u3042\u308A\u307E\u305B\u3093\uFF08\u4F8B: -3d, -12h, -1w, -1m\uFF09" }, 400);
  const key = normKey(body.key);
  const lic = await getLic(env, key);
  if (!lic) return json({ error: "\u30AD\u30FC\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
  if (!lic.expiresAt) return json({ error: "\u7121\u671F\u9650\u30AD\u30FC\u306F\u77ED\u7E2E\u3067\u304D\u307E\u305B\u3093" }, 400);
  const now = Date.now();
  const cur = new Date(lic.expiresAt).getTime();
  const target = Math.max(now, cur - dur.days * 864e5);
  const newExp = new Date(target).toISOString();
  await env.DB.prepare("UPDATE licenses SET expires_at = ? WHERE key = ?").bind(newExp, key).run();
  sendWebhook(env, "Key Shortened", 16753920, [{ name: "Key", value: `\`${key}\`` }, { name: "Shorten", value: dur.label }]);
  return json({ key, oldExpiry: lic.expiresAt, newExpiry: newExp, duration: dur.label, expiredNow: target <= now });
}
__name(apiShorten, "apiShorten");
async function apiSetActive(env, key, active) {
  const lic = await getLic(env, key);
  if (!lic) return json({ error: "\u30AD\u30FC\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
  await env.DB.prepare("UPDATE licenses SET active = ? WHERE key = ?").bind(active ? 1 : 0, key).run();
  sendWebhook(env, active ? "Key Enabled" : "Key Revoked", active ? 65280 : 16711680, [{ name: "Key", value: `\`${key}\`` }]);
  return json({ key, active });
}
__name(apiSetActive, "apiSetActive");
async function apiHwReset(env, key) {
  const lic = await getLic(env, key);
  if (!lic) return json({ error: "\u30AD\u30FC\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
  if (!lic.hwid) return json({ error: "HWID\u304C\u672A\u767B\u9332\u3067\u3059" }, 400);
  await env.DB.prepare("UPDATE licenses SET hwid = NULL, bound_at = NULL, last_hw_reset = ? WHERE key = ?").bind((/* @__PURE__ */ new Date()).toISOString(), key).run();
  sendWebhook(env, "HWID Reset", 16753920, [{ name: "Key", value: `\`${key}\`` }]);
  return json({ key, reset: true });
}
__name(apiHwReset, "apiHwReset");
async function apiDelete(env, key) {
  await ensureNoteTable(env);
  await ensureWatchTables(env);
  await env.DB.batch([env.DB.prepare("DELETE FROM license_reset_requests WHERE key = ?").bind(key), env.DB.prepare("DELETE FROM licenses WHERE key = ?").bind(key), env.DB.prepare("DELETE FROM violations WHERE key = ?").bind(key), env.DB.prepare("DELETE FROM license_notes WHERE key = ?").bind(key)]);
  sendWebhook(env, "Key Deleted", 10038562, [{ name: "Key", value: `\`${key}\`` }]);
  return json({ key, deleted: true });
}
__name(apiDelete, "apiDelete");
async function apiVlClear(env, key) {
  await env.DB.prepare("DELETE FROM violations WHERE key = ?").bind(key).run();
  return json({ key, cleared: true });
}
__name(apiVlClear, "apiVlClear");
var csvText = /* @__PURE__ */ __name((v) => '"' + String(v ?? "").replace(/^(?=[=+\-@\t\r])/, "'").replace(/"/g, '""') + '"', "csvText");
async function apiCsv(env) {
  await ensureNoteTable(env);
  const { results } = await env.DB.prepare(`SELECT *, ${NOTE_COLUMN} FROM licenses ORDER BY created_at DESC`).all();
  const lics = results.map(rowToLic);
  const header = "\u30AD\u30FC,\u30B9\u30C6\u30FC\u30BF\u30B9,\u6709\u52B9\u671F\u9650,HWID,\u30E6\u30FC\u30B6\u30FC,\u30E6\u30FC\u30B6\u30FCID,\u4F5C\u6210\u65E5,\u767A\u884C\u8005,\u767A\u884C\u8005ID,\u767A\u884C\u65E5,\u30E1\u30E2";
  const rows = lics.map((l) => [l.key, STATUS_LABELS[statusOf(l)], l.expiresAt || "\u7121\u671F\u9650", l.hwid ? "\u30ED\u30C3\u30AF\u6E08" : "\u306A\u3057", l.usedBy?.username || "", l.usedBy?.id || "", l.createdAt, l.createdBy?.username || "", l.createdBy?.id || "", l.createdAt, csvText(l.note)].join(","));
  return new Response("\uFEFF" + header + "\n" + rows.join("\n"), { headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": 'attachment; filename="licenses.csv"', ...CORS } });
}
__name(apiCsv, "apiCsv");
var watchTables;
function ensureWatchTables(env) {
  return watchTables ??= env.DB.batch([
    env.DB.prepare("CREATE TABLE IF NOT EXISTS license_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)"),
    env.DB.prepare("CREATE TABLE IF NOT EXISTS license_reset_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, user_id TEXT NOT NULL, username TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL, ip TEXT, status TEXT NOT NULL DEFAULT 'pending', decided_at TEXT, decided_by TEXT)"),
    env.DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS license_reset_pending ON license_reset_requests (key) WHERE status = 'pending'")
  ]).catch((e) => {
    watchTables = null;
    throw e;
  });
}
__name(ensureWatchTables, "ensureWatchTables");
var DEFAULT_SETTINGS = { warnViolations: 3, warnIps: 5, stopViolations: 0, stopIps: 0 };
var SETTING_MIN = { warnViolations: 1, warnIps: 2, stopViolations: 2, stopIps: 3 };
async function getSettings(env) {
  await ensureWatchTables(env);
  const row = await env.DB.prepare("SELECT value FROM license_settings WHERE name = 'watch'").first();
  return { ...DEFAULT_SETTINGS, ...row ? JSON.parse(row.value) : {} };
}
__name(getSettings, "getSettings");
async function apiSettings(env, body, log) {
  const s = {};
  for (const [k, min] of Object.entries(SETTING_MIN)) {
    const v = body?.[k], off = k.startsWith("stop") && v === 0;
    if (!Number.isInteger(v) || !off && (v < min || v > 100)) return json({ error: "\u56DE\u6570\u306F" + min + "\u301C100\u306E\u6574\u6570\u3067\u5165\u529B\u3057\u3066\u304F\u3060\u3055\u3044" }, 400);
    s[k] = v;
  }
  await ensureWatchTables(env);
  await env.DB.prepare("INSERT INTO license_settings (name, value) VALUES ('watch', ?) ON CONFLICT (name) DO UPDATE SET value = excluded.value").bind(JSON.stringify(s)).run();
  const stop = /* @__PURE__ */ __name((n) => n || "\u30AA\u30D5", "stop");
  log({ type: "settings", detail: "\u8B66\u544A: \u9055\u53CD" + s.warnViolations + "\u56DE\u30FBIP" + s.warnIps + "\u304B\u6240 / \u81EA\u52D5\u505C\u6B62: \u9055\u53CD" + stop(s.stopViolations) + "\u30FBIP" + stop(s.stopIps) });
  return json({ settings: s });
}
__name(apiSettings, "apiSettings");
function ipNetwork(ip) {
  ip = String(ip);
  if (!ip.includes(":")) return ip;
  const [head, tail] = ip.split("::");
  const parts = head ? head.split(":") : [];
  if (tail !== void 0) {
    const end = tail ? tail.split(":") : [];
    while (parts.length + end.length < 8) parts.push("0");
    parts.push(...end);
  }
  return parts.slice(0, 4).map((p) => p.replace(/^0+(?=.)/, "")).join(":");
}
__name(ipNetwork, "ipNetwork");
async function recentActivity(env, key) {
  await ensureLogTable(env);
  const since = new Date(Date.now() - 864e5).toISOString();
  const cond = /* @__PURE__ */ __name((t) => t + ".at > ? AND " + t + ".at > COALESCE((SELECT MAX(at) FROM license_logs r WHERE r.key = " + t + ".key AND r.type IN ('enable', 'hwreset')), '')" + (key ? " AND " + t + ".key = ?" : ""), "cond");
  const binds = key ? [since, key] : [since];
  const [v, a] = await env.DB.batch([
    env.DB.prepare("SELECT v.key, COUNT(*) AS c FROM violations v WHERE " + cond("v") + " GROUP BY v.key").bind(...binds),
    env.DB.prepare("SELECT a.key, a.ip FROM license_logs a WHERE a.type IN ('auth', 'hwid_lock') AND a.key IS NOT NULL AND " + cond("a") + " GROUP BY a.key, a.ip").bind(...binds)
  ]);
  const found = /* @__PURE__ */ new Map();
  const get = /* @__PURE__ */ __name((k) => found.get(k) ?? found.set(k, { violations: 0, networks: /* @__PURE__ */ new Set() }).get(k), "get");
  for (const r of v.results) get(r.key).violations = r.c;
  for (const r of a.results) get(r.key).networks.add(ipNetwork(r.ip));
  return found;
}
__name(recentActivity, "recentActivity");
async function apiAlerts(env) {
  const settings = await getSettings(env);
  const flagged = [...await recentActivity(env)].filter(([, a]) => a.violations >= settings.warnViolations || a.networks.size >= settings.warnIps);
  const alerts = [];
  for (const [key, a] of flagged.slice(0, 50)) {
    const lic = await getLic(env, key);
    if (lic) alerts.push({ key, violations: a.violations, ips: a.networks.size, status: statusOf(lic), usedBy: lic.usedBy });
  }
  alerts.sort((x, y) => y.violations + y.ips - x.violations - x.ips);
  const pending = await env.DB.prepare("SELECT COUNT(*) AS c FROM license_reset_requests WHERE status = 'pending'").first();
  return json({ alerts, settings, pendingResets: pending.c });
}
__name(apiAlerts, "apiAlerts");
async function autoStop(env, key, user, ip) {
  try {
    const s = await getSettings(env);
    if (!s.stopViolations && !s.stopIps) return;
    const a = (await recentActivity(env, key)).get(key);
    if (!a) return;
    const reasons = [];
    if (s.stopViolations && a.violations >= s.stopViolations) reasons.push("24\u6642\u9593\u306B\u9055\u53CD" + a.violations + "\u56DE");
    if (s.stopIps && a.networks.size >= s.stopIps) reasons.push("24\u6642\u9593\u306B" + a.networks.size + "\u304B\u6240\u306EIP");
    if (!reasons.length) return;
    const r = await env.DB.prepare("UPDATE licenses SET active = 0 WHERE key = ? AND active = 1").bind(key).run();
    if (!r.meta.changes) return;
    await writeLogs(env, [{ type: "auto_stop", key, user, ip, detail: reasons.join("\u30FB") }]);
    await sendWebhook(env, "\u30AD\u30FC\u3092\u81EA\u52D5\u505C\u6B62\u3057\u307E\u3057\u305F", 16711680, [{ name: "\u30AD\u30FC", value: "`" + key + "`" }, { name: "\u7406\u7531", value: reasons.join("\u30FB") }]);
  } catch (e) {
    console.error("auto stop failed", e);
  }
}
__name(autoStop, "autoStop");
var RESET_STATUS = { pending: "\u78BA\u8A8D\u5F85\u3061", approved: "\u627F\u8A8D\u6E08\u307F", rejected: "\u5374\u4E0B" };
var MAX_REASON = 300;
var MAX_REQUESTS = 3;
var RETRY_DAYS = 3;
var fmtJst = /* @__PURE__ */ __name((t) => new Date(t).toLocaleString("ja-JP", { timeZone: "Asia/Tokyo", year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "2-digit" }), "fmtJst");
async function coolingKeys(env, userId) {
  const { results } = await env.DB.prepare("SELECT key, MAX(decided_at) AS at FROM license_reset_requests WHERE user_id = ? AND decided_at > ? GROUP BY key").bind(userId, new Date(Date.now() - RETRY_DAYS * 864e5).toISOString()).all();
  return new Map(results.map((r) => [r.key, new Date(r.at).getTime() + RETRY_DAYS * 864e5]));
}
__name(coolingKeys, "coolingKeys");
async function apiResets(env) {
  await ensureWatchTables(env);
  await ensureLogTable(env);
  const { results } = await env.DB.prepare("SELECT r.id, r.key, r.user_id, r.username, r.reason, r.at, r.status, r.decided_at, r.decided_by, l.active, (SELECT COUNT(*) FROM license_logs g WHERE g.key = r.key AND g.type = 'hwreset') AS resets FROM license_reset_requests r LEFT JOIN licenses l ON l.key = r.key ORDER BY r.status = 'pending' DESC, r.id DESC LIMIT 100").all();
  return json({ requests: results });
}
__name(apiResets, "apiResets");
async function apiResetDecide(env, id, approve, admin, log) {
  await ensureWatchTables(env);
  const r = await env.DB.prepare("SELECT * FROM license_reset_requests WHERE id = ?").bind(id).first();
  if (!r) return json({ error: "\u7533\u8ACB\u304C\u898B\u3064\u304B\u308A\u307E\u305B\u3093" }, 404);
  const now = (/* @__PURE__ */ new Date()).toISOString();
  const steps = approve ? [env.DB.prepare("UPDATE licenses SET hwid = NULL, bound_at = NULL, last_hw_reset = ? WHERE key = (SELECT key FROM license_reset_requests WHERE id = ? AND status = 'pending')").bind(now, id)] : [];
  steps.push(env.DB.prepare("UPDATE license_reset_requests SET status = ?, decided_at = ?, decided_by = ? WHERE id = ? AND status = 'pending'").bind(approve ? "approved" : "rejected", now, admin.id, id));
  const done = (await env.DB.batch(steps)).at(-1);
  if (!done.meta.changes) return json({ error: "\u3053\u306E\u7533\u8ACB\u306F\u3059\u3067\u306B\u51E6\u7406\u3055\u308C\u3066\u3044\u307E\u3059" }, 409);
  log({ type: approve ? "hwreset" : "reset_reject", key: r.key, detail: (approve ? "\u7533\u8ACB\u3092\u627F\u8A8D: " : "\u7533\u8ACB\u8005: ") + r.username });
  const lic = await getLic(env, r.key);
  return json({ id, status: approve ? "approved" : "rejected", stopped: !!lic && !lic.active });
}
__name(apiResetDecide, "apiResetDecide");
async function userKeys(env, userId) {
  const { results } = await env.DB.prepare("SELECT * FROM licenses WHERE json_valid(used_by) AND CAST(json_extract(used_by, '$.id') AS TEXT) = ? ORDER BY created_at DESC LIMIT 50").bind(userId).all();
  return results.map(rowToLic).filter((l) => l.hwid && statusOf(l) !== "expired");
}
__name(userKeys, "userKeys");
async function requestReset(env, user, key, reason, ip) {
  if (!(await userKeys(env, user.id)).some((l) => l.key === key)) return "\u30AD\u30FC\u3092\u9078\u629E\u3057\u3066\u304F\u3060\u3055\u3044";
  if (!reason) return "\u7406\u7531\u3092\u5165\u529B\u3057\u3066\u304F\u3060\u3055\u3044";
  if (reason.length > MAX_REASON) return "\u7406\u7531\u306F" + MAX_REASON + "\u6587\u5B57\u307E\u3067\u3067\u3059";
  const retryAt = (await coolingKeys(env, user.id)).get(key);
  if (retryAt) return "\u3053\u306E\u30AD\u30FC\u306F" + fmtJst(retryAt) + "\u4EE5\u964D\u306B\u3082\u3046\u4E00\u5EA6\u7533\u8ACB\u3067\u304D\u307E\u3059";
  const now = (/* @__PURE__ */ new Date()).toISOString();
  const recent = await env.DB.prepare("SELECT COUNT(*) AS c FROM license_reset_requests WHERE user_id = ? AND at > ?").bind(user.id, new Date(Date.now() - 864e5).toISOString()).first();
  if (recent.c >= MAX_REQUESTS) return "\u7533\u8ACB\u306F24\u6642\u9593\u306B" + MAX_REQUESTS + "\u56DE\u307E\u3067\u3067\u3059\u3002\u6642\u9593\u3092\u304A\u3044\u3066\u3084\u308A\u76F4\u3057\u3066\u304F\u3060\u3055\u3044";
  const r = await env.DB.prepare("INSERT OR IGNORE INTO license_reset_requests (key, user_id, username, reason, at, ip) VALUES (?, ?, ?, ?, ?, ?)").bind(key, user.id, user.username, reason, now, ip).run();
  return r.meta.changes ? null : "\u3053\u306E\u30AD\u30FC\u306F\u3059\u3067\u306B\u7533\u8ACB\u6E08\u307F\u3067\u3059\u3002\u7BA1\u7406\u8005\u306E\u78BA\u8A8D\u3092\u304A\u5F85\u3061\u304F\u3060\u3055\u3044";
}
__name(requestReset, "requestReset");
async function requestKeyReset(env, key, reason, ip) {
  if (!key) return "ライセンスキーを入力してください";
  if (!reason) return "理由を入力してください";
  if (reason.length > MAX_REASON) return "理由は" + MAX_REASON + "文字までです";
  const lic = await getLic(env, key);
  if (!lic) return "キーが正しくありません";
  const st = statusOf(lic);
  if (st === "revoked") return "このキーは停止されています";
  if (st === "expired") return "このキーの有効期限は切れています";
  if (!lic.hwid) return "このキーはまだPCにロックされていません。PCにロックされているキーのみ申請できます";
  const nowMs = Date.now();
  const cutoff = new Date(nowMs - RETRY_DAYS * 864e5).toISOString();
  const decided = await env.DB.prepare("SELECT decided_at FROM license_reset_requests WHERE key = ? AND status <> 'pending' AND decided_at > ? ORDER BY decided_at DESC LIMIT 1").bind(key, cutoff).first();
  if (decided) {
    const retryAt = new Date(new Date(decided.decided_at).getTime() + RETRY_DAYS * 864e5).toISOString();
    return "このキーは" + fmtJst(retryAt) + "以降にもう一度申請できます";
  }
  const recentIp = await env.DB.prepare("SELECT COUNT(*) AS c FROM license_reset_requests WHERE ip = ? AND at > ?").bind(ip, new Date(nowMs - 864e5).toISOString()).first();
  if (recentIp && recentIp.c >= 10) return "申請が続いたため、しばらく時間をおいてからやり直してください";
  const r = await env.DB.prepare("INSERT OR IGNORE INTO license_reset_requests (key, user_id, username, reason, at, ip) VALUES (?, ?, ?, ?, ?, ?)").bind(key, "", "キー入力", reason, new Date(nowMs).toISOString(), ip).run();
  return r.meta.changes ? null : "このキーはすでに申請済みです。管理者の確認をお待ちください";
}
__name(requestKeyReset, "requestKeyReset");
function maskLicenseKey(k) {
  const m = /^DKSD-([0-9A-F]{4})-([0-9A-F]{4})-([0-9A-F]{4})-([0-9A-F]{4})$/.exec(k || "");
  return m ? "DKSD-••••-••••-••••-" + m[4] : String(k || "").slice(0, 4) + "…" + String(k || "").slice(-4);
}
__name(maskLicenseKey, "maskLicenseKey");
function resetHistoryRows(rows) {
  return rows.map((r) => `<div class="row"><span class="k">${escapeHtml(maskLicenseKey(r.key))}</span><span class="d">${escapeHtml(fmtJst(r.at))}</span><span class="badge ${r.status === "approved" ? "approved" : r.status === "rejected" ? "rejected" : "pending"}">${escapeHtml(RESET_STATUS[r.status] || r.status)}</span></div>`).join("");
}
__name(resetHistoryRows, "resetHistoryRows");
function resetSiteHtml(d) {
  const formKey = `<form id="reset-form" method="post" action="/reset">
  <div class="field"><label for="key">ライセンスキー</label><input class="key-input" id="key" name="key" value="${escapeHtml(d.key)}" placeholder="DKSD-XXXX-XXXX-XXXX-XXXX" maxlength="64" autocomplete="off" autocapitalize="characters" spellcheck="false" required></div>
  <div class="field"><div class="reason-head"><label for="reason">申請理由</label><span class="count" id="rcount"></span></div><textarea id="reason" name="reason" maxlength="${MAX_REASON}" placeholder="例: PCを買い替えたため" required>${escapeHtml(d.reason)}</textarea></div>
  <button type="submit">申請する</button>
</form>`;
  const formDiscord = `<form id="reset-form" method="post" action="/reset">
  <div class="field"><label for="key">ライセンスキー</label><select id="key" name="key">${d.keys.map((l) => `<option value="${escapeHtml(l.key)}"${l.key === d.key ? " selected" : ""}>${escapeHtml(l.key)}${l.active ? "" : "（停止中）"}</option>`).join("")}</select></div>
  <div class="field"><div class="reason-head"><label for="reason">申請理由</label><span class="count" id="rcount"></span></div><textarea id="reason" name="reason" maxlength="${MAX_REASON}" placeholder="例: PCを買い替えたため" required>${escapeHtml(d.reason)}</textarea></div>
  <button type="submit">申請する</button>
</form>`;
  const discordWait = [...d.cooling].filter(([k]) => !d.pending.has(k)).map(([k, t]) => `<p class="hint">${escapeHtml(maskLicenseKey(k))} は ${escapeHtml(fmtJst(new Date(t).toISOString()))} 以降にもう一度申請できます。</p>`).join("");
  const discordBlock = d.user ? `<div class="account"><span>Discord: <b>@${escapeHtml(d.user.username)}</b></span><a href="/reset/discord">変更</a></div>` + (d.keys.length ? formDiscord : `<p class="empty">${d.pending.size || d.cooling.size ? "今申請できるキーはほかにありません。確認待ちの申請は下の「申請状況」で確認できます。" : "申請できるキーがありません。キーを使用したDiscordアカウントでログインしているか確認してください。まだPCにロックされていないキーは、申請なしでそのまま使えます。"}</p>`) + (d.pending.size ? `<p class="hint">確認待ちの申請があります。結果は下の「申請状況」に表示されます。</p>` : "") + discordWait : "";
  const anonBlock = d.sent ? `<a class="btn ghost" href="/reset">続けて別のキーを申請する</a>` : formKey + (d.discord ? `<div class="divider">または</div><a class="btn ghost" href="/reset/discord">Discordでログインして申請する</a><p class="hint">Discord連携済みのキーは、アカウントに紐づくキーから選んで申請できます。</p>` : "");
  const statusRows = d.history.length ? `<div class="rows">${resetHistoryRows(d.history)}</div>` : (d.lookupKey ? `<p class="empty">このキーの申請履歴はありません。</p>` : (d.user ? `<p class="empty">まだ申請はありません。</p>` : ""));
  const lookupForm = d.user ? "" : `<form class="lookup" method="get" action="/reset#status"><label for="lookup-key">キーで申請状況を確認</label><div class="lookup-row"><input class="key-input" id="lookup-key" name="key" value="${escapeHtml(d.lookupKey)}" placeholder="DKSD-XXXX-XXXX-XXXX-XXXX" maxlength="64" autocomplete="off" autocapitalize="characters" spellcheck="false" required><button type="submit" class="ghost">確認</button></div></form>`;
  return `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>HWIDリセット申請 — DARKSIDE</title>
<link rel="icon" type="image/png" href="/logo.png">
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Noto+Sans+JP:wght@400;500;700;900&display=swap');
*{margin:0;padding:0;box-sizing:border-box}
html{color-scheme:dark}
body{position:relative;min-height:100vh;font:14px/1.65 'Inter','Noto Sans JP',sans-serif;color:#f4f4f6;background:#050506;overflow-x:hidden}
body::before{content:'';position:fixed;inset:0;z-index:-1;transform-origin:center;will-change:transform;background:radial-gradient(420px 300px at 58% 62%,rgba(255,255,255,.13),transparent 70%),radial-gradient(520px 380px at 94% 10%,rgba(255,255,255,.08),transparent 70%),radial-gradient(460px 420px at 4% 4%,rgba(255,255,255,.1),transparent 70%),linear-gradient(160deg,#0c0c0f,#040405 60%,#0a0a0c);animation:ds-drift 30s ease-in-out infinite}
body::after{content:'';position:fixed;inset:-25%;z-index:-1;pointer-events:none;opacity:.55;will-change:transform;background:radial-gradient(38% 46% at 28% 32%,rgba(130,140,255,.12),transparent 70%),radial-gradient(42% 44% at 72% 58%,rgba(188,128,255,.10),transparent 70%),radial-gradient(40% 40% at 52% 88%,rgba(120,205,255,.09),transparent 70%);filter:blur(34px);animation:ds-aurora 42s linear infinite}
@keyframes ds-drift{0%,100%{transform:translate3d(0,0,0) scale(1.06)}50%{transform:translate3d(-2.2%,-1.6%,0) scale(1.14)}}
@keyframes ds-aurora{0%{transform:translate3d(-7%,-5%,0) rotate(0deg)}50%{transform:translate3d(7%,5%,0) rotate(180deg)}100%{transform:translate3d(-7%,-5%,0) rotate(360deg)}}
@media(prefers-reduced-motion:reduce){body::before,body::after{animation:none!important}}
.wrap{position:relative;width:100%;max-width:1040px;margin:0 auto;padding:34px 22px 54px}
.brand{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:34px}
.logo{width:190px;max-width:55%;height:auto;filter:drop-shadow(0 0 16px rgba(255,255,255,.18))}
.pill{font-size:11px;font-weight:700;letter-spacing:.14em;color:#c9c9d4;padding:7px 12px;border:1px solid rgba(255,255,255,.18);border-radius:999px;background:rgba(255,255,255,.05);white-space:nowrap}
.hero{max-width:660px;margin-bottom:26px}
h1{font-size:clamp(26px,4vw,36px);font-weight:800;letter-spacing:-.01em;line-height:1.25;margin-bottom:10px}
.lead{color:#a9a9b2;font-size:14px}
.grid{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,.85fr);gap:18px;align-items:start}
.card{border:1px solid rgba(255,255,255,.16);border-radius:18px;padding:26px;background:linear-gradient(160deg,rgba(255,255,255,.105),rgba(255,255,255,.03) 48%,rgba(255,255,255,.05));box-shadow:0 24px 70px rgba(0,0,0,.35)}
.card.flat{padding:20px;background:linear-gradient(160deg,rgba(255,255,255,.06),rgba(255,255,255,.02))}
.side{display:grid;gap:18px}
h2{font-size:12px;font-weight:700;letter-spacing:.1em;color:#d6d6e0;margin-bottom:13px;text-transform:uppercase}
.steps{list-style:none;display:grid;gap:11px}
.steps li{display:flex;gap:11px;align-items:flex-start;color:#b9b9c3;font-size:13px}
.steps li span{flex:0 0 auto;width:22px;height:22px;border-radius:50%;border:1px solid rgba(255,255,255,.28);display:inline-flex;align-items:center;justify-content:center;font-size:11px;font-weight:700;color:#fff;background:rgba(255,255,255,.06)}
.notes{list-style:none;display:grid;gap:9px;font-size:12px;color:#a9a9b2}
.notes li{padding-left:14px;position:relative}
.notes li::before{content:'';position:absolute;left:0;top:.62em;width:5px;height:5px;border-radius:50%;background:rgba(255,255,255,.45)}
label{display:block;font-size:12px;font-weight:700;color:#a9a9b2;margin:0 0 7px}
.field + .field{margin-top:16px}
input,select,textarea{width:100%;padding:12px 13px;border-radius:10px;border:1px solid rgba(255,255,255,.16);background:rgba(255,255,255,.045);color:#f4f4f6;font:14px 'Inter','Noto Sans JP',sans-serif;transition:border-color .15s,box-shadow .15s}
.key-input{font-family:Consolas,ui-monospace,monospace!important;letter-spacing:.06em;text-transform:uppercase}
.key-input::placeholder{color:#77777f;letter-spacing:.02em}
select{background-color:#151519}
textarea{min-height:104px;resize:vertical;line-height:1.6}
input:focus-visible,select:focus-visible,textarea:focus-visible{outline:none;border-color:rgba(255,255,255,.5);box-shadow:0 0 0 3px rgba(255,255,255,.1)}
.reason-head{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:7px}
.reason-head label{margin:0}
.count{font-size:11px;color:#8d8d98;font-variant-numeric:tabular-nums}
button,.btn{width:100%;margin-top:18px;cursor:pointer;font:700 14px 'Inter','Noto Sans JP',sans-serif;padding:13px 16px;border-radius:10px;border:1px solid rgba(255,255,255,.34);background:linear-gradient(180deg,rgba(255,255,255,.27),rgba(255,255,255,.13));color:#fff;transition:background .15s}
button:hover,.btn:hover{background:rgba(255,255,255,.3)}
button:focus-visible,.btn:focus-visible{outline:2px solid #fff;outline-offset:3px}
button:disabled{opacity:.6;cursor:default}
.btn.ghost,button.ghost{background:rgba(255,255,255,.05);border-color:rgba(255,255,255,.2);font-weight:600}
.btn.ghost:hover,button.ghost:hover{background:rgba(255,255,255,.12)}
.btn{display:block;text-align:center;text-decoration:none}
.banner{margin-bottom:18px;padding:13px 15px;border-radius:12px;font-size:13px;font-weight:600;line-height:1.6}
.banner.ok{color:#9af0c0;border:1px solid rgba(110,231,168,.35);background:rgba(52,211,153,.09)}
.banner.err{color:#ff9c9c;border:1px solid rgba(255,120,120,.35);background:rgba(255,90,90,.08)}
.account{display:flex;justify-content:space-between;gap:12px;align-items:center;font-size:12px;color:#a9a9b2;margin-bottom:16px;padding-bottom:14px;border-bottom:1px solid rgba(255,255,255,.1)}
.account b{color:#f4f4f6}
.account a{color:#dcdce6}
.divider{display:flex;align-items:center;gap:12px;margin-top:20px;color:#7e7e8a;font-size:11px;letter-spacing:.08em}
.divider::before,.divider::after{content:'';flex:1;height:1px;background:rgba(255,255,255,.12)}
.hint{margin-top:12px;font-size:12px;color:#93939e}
.empty{color:#8f8f9b;font-size:13px}
.status-card{margin-top:18px}
.rows{display:grid}
.row{display:grid;grid-template-columns:minmax(0,1fr) auto auto;gap:12px;align-items:center;padding:11px 0;border-top:1px solid rgba(255,255,255,.09);font-size:13px}
.row:first-child{border-top:none;padding-top:0}
.row:last-child{padding-bottom:0}
.row .k{font-family:Consolas,ui-monospace,monospace;color:#d7d7e2;font-size:12px;letter-spacing:.03em;overflow-wrap:anywhere}
.row .d{color:#8f8f9b;font-size:12px;white-space:nowrap}
.badge{display:inline-flex;align-items:center;font-size:11px;font-weight:700;padding:4px 10px;border-radius:999px;border:1px solid transparent;white-space:nowrap}
.badge.pending{color:#ffd88a;border-color:rgba(255,200,90,.35);background:rgba(255,190,70,.08)}
.badge.approved{color:#9af0c0;border-color:rgba(110,231,168,.35);background:rgba(52,211,153,.09)}
.badge.rejected{color:#ff9c9c;border-color:rgba(255,120,120,.35);background:rgba(255,90,90,.08)}
.lookup{margin:0 0 16px;padding:0 0 16px;border-bottom:1px solid rgba(255,255,255,.1)}
.lookup-row{display:flex;gap:10px}
.lookup-row input{flex:1;min-width:0}
.lookup-row button{width:auto;margin-top:0;flex:0 0 auto;padding:12px 20px}
footer{margin-top:34px;text-align:center;font-size:11px;color:#6d6d78;letter-spacing:.08em}
@media (max-width:820px){.grid{grid-template-columns:1fr}.card{padding:22px}.wrap{padding:24px 16px 42px}.brand{margin-bottom:26px}.row{grid-template-columns:minmax(0,1fr) auto;row-gap:4px}.row .badge{grid-column:2}}
</style>
</head>
<body>
<main class="wrap">
  <header class="brand"><img class="logo" src="/logo.png" alt="DARKSIDE"><span class="pill">HWID RESET</span></header>
  <section class="hero">
    <h1>HWIDリセット申請</h1>
    <p class="lead">PCを買い替えたときなどに、ライセンスキーのPCロック解除を申請できます。管理者が確認して承認すると、新しいPCでローダーを使えるようになります。</p>
  </section>
  <div class="grid">
    <section class="card">
      ${d.sent ? '<div class="banner ok" role="status">申請を送信しました。管理者の確認をお待ちください。承認されると、新しいPCでローダーを使えるようになります。</div>' : ""}
      ${d.error ? `<div class="banner err" role="alert">${escapeHtml(d.error)}</div>` : ""}
      ${d.user ? discordBlock : anonBlock}
    </section>
    <aside class="side">
      <div class="card flat">
        <h2>申請の流れ</h2>
        <ol class="steps">
          <li><span>1</span>ライセンスキーと理由を入力して申請</li>
          <li><span>2</span>管理者が内容を確認して承認・却下</li>
          <li><span>3</span>承認されたら新しいPCでローダーを起動</li>
        </ol>
      </div>
      <div class="card flat">
        <h2>注意点</h2>
        <ul class="notes">
          <li>PCにロックされているキーのみ申請できます。まだロックされていないキーは申請不要でそのまま使えます。</li>
          <li>承認されると以前のPCのロックが解除され、次にローダーを起動したPCに新しくロックされます。</li>
          <li>同じキーで再申請できるのは、承認・却下から3日後です。</li>
          <li>確認待ちの申請があるキーは、結果が出るまで再申請できません。</li>
          <li>申請が続くと一時的に制限がかかることがあります。</li>
        </ul>
      </div>
    </aside>
  </div>
  <section class="card status-card" id="status">
    <h2>申請状況</h2>
    ${lookupForm}
    ${statusRows}
  </section>
  <footer>DARKSIDE — HWID RESET REQUEST</footer>
</main>
<script>
(function(){
  var r=document.getElementById('reason'),c=document.getElementById('rcount');
  if(r&&c){var u=function(){c.textContent=r.value.length+' / '+r.maxLength;};r.addEventListener('input',u);u();}
  var f=document.getElementById('reset-form');
  if(f){f.addEventListener('submit',function(){var b=f.querySelector('button[type="submit"]');if(b){b.disabled=true;b.textContent='送信中…';}});}
})();
</script>
</body>
</html>`;
}
__name(resetSiteHtml, "resetSiteHtml");
async function handleResetPage(req, env, url, ip, ctx) {
  if (url.pathname === "/reset/discord") {
    if (!discordEnabled(env) || req.method !== "GET") return downloadPage("<h1>ページがありません</h1>", 404);
    const start = await startDiscordLogin(env, url, { reset: true });
    return redirectWithCookie(start.location, start.cookie);
  }
  const useDiscord = discordEnabled(env);
  const user = useDiscord ? await readSigned(env, "user", getCookie(req, "ds_user")) : null;
  await ensureWatchTables(env);
  let error = null, sent = false, reason = "", key = "";
  if (req.method === "POST") {
    try {
      const f = await req.formData();
      key = normKey(f.get("key"));
      reason = String(f.get("reason") ?? "").replace(/\r\n/g, "\n").trim();
    } catch {
    }
    const retry = await hitRateLimit(env, "reset:ip:" + ip, 15, 6e4);
    if (retry) error = "申請が続いたため、しばらく待ってからやり直してください";
    else if (user) error = await requestReset(env, user, key, reason, ip);
    else error = await requestKeyReset(env, key, reason, ip);
    if (!error) {
      sent = true;
      ctx.waitUntil(writeLogs(env, [{ type: "reset_request", key, user: user ? user.username : "キー入力", ip, detail: reason }]));
      ctx.waitUntil(sendWebhook(env, "HWIDリセットの申請", 16753920, [{ name: "キー", value: "`" + key + "`" }, { name: "Discord", value: user ? user.username : "未ログイン（キー入力）" }, { name: "理由", value: reason.slice(0, 200) }]));
    }
  }
  let history = [], lookupKey = "", keys = [], cooling = /* @__PURE__ */ new Map(), pending = /* @__PURE__ */ new Set();
  if (user) {
    const { results: h } = await env.DB.prepare("SELECT key, at, status, decided_at FROM license_reset_requests WHERE user_id = ? ORDER BY id DESC LIMIT 5").bind(user.id).all();
    history = h;
    pending = new Set((await env.DB.prepare("SELECT key FROM license_reset_requests WHERE user_id = ? AND status = 'pending'").bind(user.id).all()).results.map((r) => r.key));
    cooling = await coolingKeys(env, user.id);
    keys = (await userKeys(env, user.id)).filter((l) => !pending.has(l.key) && !cooling.has(l.key));
  } else {
    lookupKey = req.method === "POST" ? key : normKey(url.searchParams.get("key"));
    if (lookupKey) {
      const { results: h } = await env.DB.prepare("SELECT key, at, status, decided_at FROM license_reset_requests WHERE key = ? ORDER BY id DESC LIMIT 5").bind(lookupKey).all();
      history = h;
    }
  }
  const html = resetSiteHtml({ user, discord: useDiscord, keys, cooling, pending, key, reason, error, sent, history, lookupKey });
  return new Response(html, { status: error ? 400 : 200, headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store" } });
}
__name(handleResetPage, "handleResetPage");
async function handleActivate(req, env, ctx) {
  const ip = req.headers.get("CF-Connecting-IP") || "unknown";
  const rlIp = await hitRateLimit(env, "act:ip:" + ip, 20, 6e4);
  if (rlIp) return tooMany(rlIp);
  let body;
  try {
    body = await req.json();
  } catch {
    return json({ success: false, message: "invalid json" }, 400);
  }
  const key = normKey(body.key);
  const hwid = String(body.hwid || "");
  if (!key || !hwid) return json({ success: false, message: "key and hwid required" }, 400);
  const rlKey = await hitRateLimit(env, "act:key:" + key, 8, 6e4);
  if (rlKey) return tooMany(rlKey);
  const lic = await getLic(env, key);
  if (!lic) return json({ success: false, message: "invalid key" }, 403);
  const st = statusOf(lic);
  if (st !== "active") return json({ success: false, message: STATUS_LABELS[st] }, 403);
  const hashed = await hashHwid(hwid);
  const log = /* @__PURE__ */ __name((type) => ctx.waitUntil(writeLogs(env, [{ type, key, user: lic.usedBy?.username, ip }]).then(() => autoStop(env, key, lic.usedBy?.username, ip))), "log");
  if (!lic.hwid) {
    let bound = false;
    try {
      const info = await env.DB.prepare("UPDATE licenses SET hwid = ?, bound_at = ? WHERE key = ? AND hwid IS NULL").bind(hashed, (/* @__PURE__ */ new Date()).toISOString(), key).run();
      bound = info.meta.changes === 1;
    } catch (e) {
      console.error("hwid bind write failed", e);
    }
    if (bound) {
      log("hwid_lock");
      return json({ success: true, message: "Locked to this PC", expiresAt: lic.expiresAt });
    }
    let fresh = null;
    try {
      fresh = await getLic(env, key);
    } catch (e) {
      fresh = null;
    }
    if (fresh) lic.hwid = fresh.hwid;
    if (!lic.hwid) {
      // D1 write quota blocked the bind; do not misread the still-null hwid as
      // a foreign-PC violation. Let the key in and bind on the next attempt.
      log("auth");
      return json({ success: true, message: "Authenticated", expiresAt: lic.expiresAt });
    }
  }
  if (lic.hwid !== hashed) {
    let recentViolation = null;
    try {
      recentViolation = await env.DB.prepare("SELECT 1 AS x FROM violations WHERE key = ? AND hwid = ? AND at > ?").bind(key, hashed.slice(0, 12), new Date(Date.now() - 6e5).toISOString()).first();
      if (!recentViolation) {
        await env.DB.prepare("INSERT INTO violations (key, at, hwid, ip) VALUES (?, ?, ?, ?)").bind(key, (/* @__PURE__ */ new Date()).toISOString(), hashed.slice(0, 12), ip).run();
      }
    } catch (e) {
      console.error("violation write failed", e);
    }
    ctx.waitUntil(autoStop(env, key, lic.usedBy?.username, ip));
    return json({ success: false, message: "Locked to another PC. Ask admin for HWID reset." }, 403);
  }
  log("auth");
  return json({ success: true, message: "Authenticated", expiresAt: lic.expiresAt });
}
__name(handleActivate, "handleActivate");
var LOADER_KEY = "DARKSIDEBPBP.zip";
var MAX_LOADER_BYTES = 25 * 1024 * 1024;
function escapeHtml(v) {
  return String(v).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
}
__name(escapeHtml, "escapeHtml");
async function loaderInfo(env) {
  const { keys } = await env.LOADER_FILES.list({ prefix: LOADER_KEY });
  const k = keys.find((x) => x.name === LOADER_KEY);
  return k ? { name: LOADER_KEY, size: null, uploadedAt: null, ...k.metadata } : null;
}
__name(loaderInfo, "loaderInfo");
async function loaderLink(env) {
  const stored = await env.LOADER_FILES.get("loader_link");
  let token = typeof stored === "string" ? stored : stored ? new TextDecoder().decode(stored) : "";
  if (!/^[0-9a-f]{32}$/.test(token || "")) {
    token = toHex(crypto.getRandomValues(new Uint8Array(16)));
    await env.LOADER_FILES.put("link_" + token, "1", { metadata: { createdAt: (/* @__PURE__ */ new Date()).toISOString(), expiresAt: null } });
    await env.LOADER_FILES.put("loader_link", token);
  }
  return token;
}
__name(loaderLink, "loaderLink");
async function apiLoaderInfo(env) {
  return json({ file: await loaderInfo(env), link: await loaderLink(env) });
}
__name(apiLoaderInfo, "apiLoaderInfo");
async function apiLoaderUpload(req, env, url, ctx) {
  const name = (url.searchParams.get("name") || "").replace(/[\x00-\x1f\x7f\\/:*?"<>|]/g, "_").trim();
  if (!/\.(exe|zip)$/i.test(name) || name.length > 100) return json({ error: "100\u6587\u5B57\u4EE5\u5185\u306E .exe \u307E\u305F\u306F .zip \u30D5\u30A1\u30A4\u30EB\u3092\u9078\u629E\u3057\u3066\u304F\u3060\u3055\u3044" }, 400);
  if (Number(req.headers.get("content-length")) > MAX_LOADER_BYTES) return json({ error: "\u30D5\u30A1\u30A4\u30EB\u306F25MB\u307E\u3067\u3067\u3059" }, 413);
  const data = await req.arrayBuffer();
  if (!data.byteLength) return json({ error: "\u30D5\u30A1\u30A4\u30EB\u304C\u7A7A\u3067\u3059" }, 400);
  if (data.byteLength > MAX_LOADER_BYTES) return json({ error: "\u30D5\u30A1\u30A4\u30EB\u306F25MB\u307E\u3067\u3067\u3059" }, 413);
  const file = { name, size: data.byteLength, uploadedAt: (/* @__PURE__ */ new Date()).toISOString() };
  await env.LOADER_FILES.put(LOADER_KEY, data, { metadata: file });
  ctx.waitUntil(sendWebhook(env, "Loader Updated", 45300, [{ name: "File", value: name }, { name: "Size", value: String(file.size) + " bytes" }]));
  return json({ file });
}
__name(apiLoaderUpload, "apiLoaderUpload");
async function serveLoader(env) {
  const { value, metadata } = await env.LOADER_FILES.getWithMetadata(LOADER_KEY, { type: "stream" });
  if (!value) return new Response("File not found.", { status: 404 });
  const name = metadata?.name || LOADER_KEY;
  const headers = {
    "content-type": "application/octet-stream",
    "content-disposition": `attachment; filename="${name.replace(/[^\x20-\x7e]/g, "_")}"; filename*=UTF-8''${encodeURIComponent(name).replace(/['()]/g, (c) => "%" + c.charCodeAt(0).toString(16))}`,
    "cache-control": "no-store",
    "x-content-type-options": "nosniff"
  };
  return new Response(value, { headers });
}
__name(serveLoader, "serveLoader");
var PUBLIC_LOADER_KEY = "DARKSIDEBPBP.exe";
async function servePublicLoader(env) {
  const { value, metadata } = await env.LOADER_FILES.getWithMetadata(PUBLIC_LOADER_KEY, { type: "stream" });
  if (!value) return new Response("File not found.", { status: 404 });
  return new Response(value, { headers: { "content-type": "application/octet-stream", "content-disposition": `attachment; filename="${PUBLIC_LOADER_KEY}"`, "cache-control": "no-store", "x-content-type-options": "nosniff" } });
}
__name(servePublicLoader, "servePublicLoader");
function downloadPage(body, status) {
  return new Response(DOWNLOAD_PAGE.replace("{{BODY}}", () => body), { status, headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store" } });
}
__name(downloadPage, "downloadPage");
var discordEnabled = /* @__PURE__ */ __name((env) => !!(env.DISCORD_CLIENT_ID && env.DISCORD_CLIENT_SECRET && env.AUTH_PASSWORD), "discordEnabled");
var discordBase = /* @__PURE__ */ __name((env) => env.DISCORD_BASE || "https://discord.com", "discordBase");
async function signData(env, purpose, data) {
  const payload = toHex(new TextEncoder().encode(JSON.stringify(data)));
  return payload + "." + toHex(await crypto.subtle.sign("HMAC", await sessionKey(env), new TextEncoder().encode(purpose + ":" + payload)));
}
__name(signData, "signData");
async function readSigned(env, purpose, value) {
  const m = /^((?:[0-9a-f]{2})+)\.([0-9a-f]{64})$/.exec(value || "");
  if (!m || !await crypto.subtle.verify("HMAC", await sessionKey(env), hexToBytes(m[2]), new TextEncoder().encode(purpose + ":" + m[1]))) return null;
  const data = JSON.parse(new TextDecoder().decode(hexToBytes(m[1])));
  return data.exp > Date.now() ? data : null;
}
__name(readSigned, "readSigned");
function getCookie(req, name) {
  for (const c of (req.headers.get("Cookie") || "").split(/; */)) if (c.startsWith(name + "=")) return c.slice(name.length + 1);
  return null;
}
__name(getCookie, "getCookie");
function redirectWithCookie(location, cookie) {
  return new Response(null, { status: 302, headers: { location, "set-cookie": cookie + "; Path=/; HttpOnly; Secure; SameSite=Lax", "cache-control": "no-store" } });
}
__name(redirectWithCookie, "redirectWithCookie");
async function adminDiscord(env, id) {
  return env.DB.prepare("SELECT discord_id, username AS discord_name FROM license_admin_discord WHERE admin_id = ?").bind(id).first();
}
__name(adminDiscord, "adminDiscord");
async function cacheProfile(env, u) {
  const profile = { username: u.username, name: u.global_name || u.username, avatar: u.avatar ?? null };
  await env.LOADER_FILES.put("duser_" + u.id, JSON.stringify(profile), { expirationTtl: 21600 });
  return profile;
}
__name(cacheProfile, "cacheProfile");
async function apiDiscordUsers(env, url) {
  const ids = [...new Set((url.searchParams.get("ids") || "").split(","))].filter((id) => /^\d{15,21}$/.test(id)).slice(0, 40);
  const users = {};
  let error = null;
  const token = (env.DISCORD_TOKEN || "").trim().replace(/^Bot\s+/i, "");
  await Promise.all(ids.map(async (id) => {
    const cached = await env.LOADER_FILES.get("duser_" + id, { type: "json" });
    if (cached) {
      users[id] = cached;
      return;
    }
    if (!token) {
      error = "\u30C8\u30FC\u30AF\u30F3\u672A\u8A2D\u5B9A";
      return;
    }
    const r = await fetch(discordBase(env) + "/api/v10/users/" + id, { headers: { Authorization: "Bot " + token, "User-Agent": "DiscordBot (" + url.origin + ", 1.0)" } });
    if (!r.ok) {
      console.error("discord user lookup failed", r.status, (await r.text()).slice(0, 200));
      if (r.status !== 404) error = r.status === 401 ? "\u30DC\u30C3\u30C8\u306E\u30C8\u30FC\u30AF\u30F3\u304C\u7121\u52B9\u3067\u3059\uFF08401\uFF09" : "Discord\u306E\u5FDC\u7B54: " + r.status;
      return;
    }
    users[id] = await cacheProfile(env, await r.json());
  }));
  return json({ users, error });
}
__name(apiDiscordUsers, "apiDiscordUsers");
async function startDiscordLogin(env, url, target) {
  const nonce = toHex(crypto.getRandomValues(new Uint8Array(16)));
  const state = await signData(env, "state", { ...target, nonce, exp: Date.now() + 6e5 });
  const q = new URLSearchParams({ client_id: env.DISCORD_CLIENT_ID, response_type: "code", redirect_uri: url.origin + "/api/discord/callback", scope: "identify", state });
  return { location: discordBase(env) + "/oauth2/authorize?" + q, cookie: "ds_state=" + nonce + "; Max-Age=600" };
}
__name(startDiscordLogin, "startDiscordLogin");
async function handleDiscordCallback(req, env, url) {
  const failed = downloadPage("<h1>\u30ED\u30B0\u30A4\u30F3\u3067\u304D\u307E\u305B\u3093\u3067\u3057\u305F</h1><p>\u3082\u3046\u4E00\u5EA6\u5143\u306E\u30DA\u30FC\u30B8\u3092\u958B\u3044\u3066\u3084\u308A\u76F4\u3057\u3066\u304F\u3060\u3055\u3044\u3002</p>", 400);
  if (!discordEnabled(env)) return failed;
  const state = await readSigned(env, "state", url.searchParams.get("state"));
  const code = url.searchParams.get("code");
  if (!state || !code || getCookie(req, "ds_state") !== state.nonce) return failed;
  const tokenRes = await fetch(discordBase(env) + "/api/v10/oauth2/token", { method: "POST", body: new URLSearchParams({ client_id: env.DISCORD_CLIENT_ID, client_secret: env.DISCORD_CLIENT_SECRET, grant_type: "authorization_code", code, redirect_uri: url.origin + "/api/discord/callback" }) });
  if (!tokenRes.ok) {
    console.error("discord token exchange failed", tokenRes.status);
    return failed;
  }
  const { access_token } = await tokenRes.json();
  const userRes = await fetch(discordBase(env) + "/api/v10/users/@me", { headers: { Authorization: "Bearer " + access_token } });
  if (!userRes.ok) {
    console.error("discord user fetch failed", userRes.status);
    return failed;
  }
  const profile = await userRes.json();
  const { id, username } = profile;
  await cacheProfile(env, profile);
  if (state.admin) {
    await ensureAdminTable(env);
    const exists = state.admin === OWNER_ID || await env.DB.prepare("SELECT 1 FROM license_admins WHERE id = ?").bind(state.admin).first();
    if (!exists) return failed;
    await env.DB.prepare("INSERT INTO license_admin_discord (admin_id, discord_id, username) VALUES (?, ?, ?) ON CONFLICT (admin_id) DO UPDATE SET discord_id = excluded.discord_id, username = excluded.username").bind(state.admin, id, username).run();
    await writeLogs(env, [{ type: "discord_link", user: state.admin, ip: req.headers.get("CF-Connecting-IP"), detail: username + " (" + id + ")" }]);
    return redirectWithCookie("/", "ds_state=; Max-Age=0");
  }
  return redirectWithCookie(state.reset ? "/reset" : "/d/" + state.link, "ds_user=" + await signData(env, "user", { id, username, exp: Date.now() + 36e5 }) + "; Max-Age=3600");
}
__name(handleDiscordCallback, "handleDiscordCallback");
async function claimKey(env, key, user) {
  if (!key) return { error: "\u30E9\u30A4\u30BB\u30F3\u30B9\u30AD\u30FC\u3092\u5165\u529B\u3057\u3066\u304F\u3060\u3055\u3044" };
  let lic = await getLic(env, key);
  if (!lic) return { error: "\u30AD\u30FC\u304C\u6B63\u3057\u304F\u3042\u308A\u307E\u305B\u3093" };
  const st = statusOf(lic);
  if (st === "expired") return { error: "\u3053\u306E\u30AD\u30FC\u306F\u6709\u52B9\u671F\u9650\u304C\u5207\u308C\u3066\u3044\u307E\u3059" };
  if (st === "revoked") return { error: "\u3053\u306E\u30AD\u30FC\u306F\u505C\u6B62\u3055\u308C\u3066\u3044\u307E\u3059" };
  if (user && !lic.usedBy) {
    await env.DB.prepare("UPDATE licenses SET used_by = ? WHERE key = ? AND used_by IS NULL").bind(JSON.stringify({ id: user.id, username: user.username }), key).run();
    lic = await getLic(env, key);
  }
  if (user && String(lic?.usedBy?.id) !== user.id) return { error: "\u3053\u306E\u30AD\u30FC\u306F\u5225\u306EDiscord\u30A2\u30AB\u30A6\u30F3\u30C8\u3067\u4F7F\u7528\u3055\u308C\u3066\u3044\u307E\u3059", user: lic?.usedBy };
  await env.DB.prepare("UPDATE licenses SET redeemed_at = COALESCE(redeemed_at, ?) WHERE key = ?").bind((/* @__PURE__ */ new Date()).toISOString(), key).run();
  return { user: lic.usedBy };
}
__name(claimKey, "claimKey");
async function handleShare(req, env, url, ip, ctx) {
  const m = /^\/d\/([0-9a-f]{32})(\/discord)?$/.exec(url.pathname);
  if (!m || !await env.LOADER_FILES.get("link_" + m[1]))
    return downloadPage("<h1>\u30EA\u30F3\u30AF\u304C\u7121\u52B9\u3067\u3059</h1><p>\u6709\u52B9\u671F\u9650\u304C\u5207\u308C\u305F\u304B\u3001\u7121\u52B9\u5316\u3055\u308C\u307E\u3057\u305F\u3002<br>\u7BA1\u7406\u8005\u306B\u65B0\u3057\u3044\u30EA\u30F3\u30AF\u3092\u4F9D\u983C\u3057\u3066\u304F\u3060\u3055\u3044\u3002</p>", 404);
  const useDiscord = discordEnabled(env);
  if (m[2]) {
    if (!useDiscord || req.method !== "GET") return downloadPage("<h1>\u30DA\u30FC\u30B8\u304C\u3042\u308A\u307E\u305B\u3093</h1>", 404);
    const start = await startDiscordLogin(env, url, { link: m[1] });
    return redirectWithCookie(start.location, start.cookie);
  }
  const file = await loaderInfo(env);
  if (!file) return downloadPage("<h1>\u30D5\u30A1\u30A4\u30EB\u304C\u3042\u308A\u307E\u305B\u3093</h1><p>\u73FE\u5728\u30C0\u30A6\u30F3\u30ED\u30FC\u30C9\u3067\u304D\u308B\u30D5\u30A1\u30A4\u30EB\u304C\u3042\u308A\u307E\u305B\u3093\u3002</p>", 404);
  const size = file.size ? " \xB7 " + (file.size / 1048576).toFixed(2) + " MB" : "";
  const title = "<h1>\u30ED\u30FC\u30C0\u30FC\u306E\u30C0\u30A6\u30F3\u30ED\u30FC\u30C9</h1><p>" + escapeHtml(file.name) + size + "</p>";
  const user = useDiscord ? await readSigned(env, "user", getCookie(req, "ds_user")) : null;
  if (useDiscord && !user)
    return downloadPage(title + `<a class="btn" href="/d/${m[1]}/discord">Discord\u3067\u30ED\u30B0\u30A4\u30F3</a><p class="note">\u30AD\u30FC\u306E\u4F7F\u7528\u8005\u3092\u78BA\u8A8D\u3059\u308B\u305F\u3081\u3001Discord\u306E\u30E6\u30FC\u30B6\u30FCID\u3068\u30E6\u30FC\u30B6\u30FC\u540D\u3092\u53D6\u5F97\u3057\u3001\u30C0\u30A6\u30F3\u30ED\u30FC\u30C9\u306E\u8A18\u9332\u306B\u6B8B\u3057\u307E\u3059\u3002</p>`, req.method === "POST" ? 401 : 200);
  let error = "", key = "";
  if (req.method === "POST") {
    try {
      key = normKey((await req.formData()).get("key")).slice(0, 64);
    } catch {
    }
    const claim = await claimKey(env, key, user);
    if (!claim.error) {
      ctx.waitUntil(writeLogs(env, [{ type: "download", key, user: claim.user?.username, ip, detail: file.name }]));
      return serveLoader(env);
    }
    error = claim.error;
    if (claim.user) ctx.waitUntil(writeLogs(env, [{ type: "download_deny", key, user: user.username, ip, detail: "\u767B\u9332\u6E08\u307F\u30E6\u30FC\u30B6\u30FC: " + claim.user.username }]));
  }
  return downloadPage(title + `
${user ? `<p class="account">Discord: <b>${escapeHtml(user.username)}</b>\uFF08<a href="/d/${m[1]}/discord">\u5909\u66F4</a>\uFF09</p>` : ""}<form method="post"><label for="key">\u30E9\u30A4\u30BB\u30F3\u30B9\u30AD\u30FC</label>
<input id="key" name="key" value="${escapeHtml(key)}" placeholder="DKSD-XXXX-XXXX-XXXX-XXXX" maxlength="64" autocomplete="off" autocapitalize="characters" spellcheck="false" required>
<div class="error" role="alert">${error}</div>
<button>\u30C0\u30A6\u30F3\u30ED\u30FC\u30C9</button></form>
<p class="note">${user ? "\u30AD\u30FC\u306F\u3053\u306EDiscord\u30A2\u30AB\u30A6\u30F3\u30C8\u306B\u30ED\u30C3\u30AF\u3055\u308C\u307E\u3059\u3002\u3055\u3089\u306B\u3001" : "\u30AD\u30FC\u306F\u3001"}\u30ED\u30FC\u30C0\u30FC\u3092\u6700\u521D\u306B\u8D77\u52D5\u3057\u305FPC\u306B\u3082\u30ED\u30C3\u30AF\u3055\u308C\u3001\u307B\u304B\u306EPC\u3067\u306F\u4F7F\u3048\u306A\u304F\u306A\u308A\u307E\u3059\u3002\u30C0\u30A6\u30F3\u30ED\u30FC\u30C9\u3068\u8A8D\u8A3C\u306E\u65E5\u6642\u3001IP\u30A2\u30C9\u30EC\u30B9\u306F\u8A18\u9332\u3055\u308C\u307E\u3059\u3002</p>${user ? '<p class="note account"><a href="/reset">PC\u3092\u66FF\u3048\u305F\u5834\u5408\u306FHWID\u30EA\u30BB\u30C3\u30C8\u3092\u7533\u8ACB</a></p>' : ""}`, error ? 403 : 200);
}
__name(handleShare, "handleShare");
var index_default = {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
    const ip = req.headers.get("CF-Connecting-IP") || "unknown";
    let actor = null;
    const log = /* @__PURE__ */ __name((...rows) => ctx.waitUntil(writeLogs(env, rows.map((r) => ({ user: actor, ip, ...r })))), "log");
    const logOk = /* @__PURE__ */ __name(async (pending, row) => {
      const res = await pending;
      if (res.ok) log(row);
      return res;
    }, "logOk");
    if (req.method === "POST" && url.pathname === "/api/activate") return handleActivate(req, env, ctx);
    if (req.method === "POST" && url.pathname === "/api/heartbeat/init") return handleHeartbeatInit(req, env);
    if (req.method === "POST" && url.pathname === "/api/heartbeat") return handleHeartbeat(req, env);
    if (req.method === "POST" && url.pathname === "/api/offline") return handleOffline(req, env);
    if (req.method === "POST" && url.pathname === "/api/login") {
      if (await loginBlocked(env, ip)) return json({ error: "\u5931\u6557\u304C\u7D9A\u3044\u305F\u305F\u3081\u3001\u30ED\u30B0\u30A4\u30F3\u3092\u4E00\u6642\u505C\u6B62\u3057\u3066\u3044\u307E\u3059\u300215\u5206\u307B\u3069\u5F85\u3063\u3066\u304B\u3089\u3084\u308A\u76F4\u3057\u3066\u304F\u3060\u3055\u3044" }, 429);
      let body = null;
      try {
        body = await req.json();
      } catch {
      }
      const session = await signIn(env, body?.id, body?.password);
      if (session) {
        actor = session.id;
        const device = await claimDevice(req, env, session.id, ip);
        if (!device) {
          log({ type: "login_device" });
          return json({ error: "\u3053\u306E\u7AEF\u672B\u306F\u767B\u9332\u3055\u308C\u3066\u3044\u307E\u305B\u3093\u3002\u767B\u9332\u6E08\u307F\u306E\u7AEF\u672B\u304B\u3089\u30ED\u30B0\u30A4\u30F3\u3059\u308B\u304B\u3001\u30AA\u30FC\u30CA\u30FC\u306B\u7AEF\u672B\u306E\u89E3\u9664\u3092\u4F9D\u983C\u3057\u3066\u304F\u3060\u3055\u3044" }, 403);
        }
        await env.DB.prepare("UPDATE license_admins SET last_login = ? WHERE id = ?").bind((/* @__PURE__ */ new Date()).toISOString(), session.id).run();
        log(...device.added ? [{ type: "device_add" }] : [], { type: "login" });
        const linkedDiscord = await env.DB.prepare("SELECT 1 AS x FROM license_admin_discord WHERE admin_id = ?").bind(session.id).first();
        const res = json({ success: true, token: await signData(env, "admin", { ...session, exp: Date.now() + SESSION_MS }), discordLinked: !!linkedDiscord });
        res.headers.append("set-cookie", "ds_device=" + device.secret + "; Path=/; Max-Age=34560000; HttpOnly; Secure; SameSite=Strict");
        return res;
      }
      await writeLogs(env, [{ type: "login_fail", ip }]);
      return json({ error: "\u30E6\u30FC\u30B6\u30FCID\u307E\u305F\u306F\u30D1\u30B9\u30EF\u30FC\u30C9\u304C\u6B63\u3057\u304F\u3042\u308A\u307E\u305B\u3093" }, 401);
    }
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/admin"))
      return new Response(PAGE, { headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store, no-cache, must-revalidate", "pragma": "no-cache", "expires": "0" } });
    if (req.method === "GET" && url.pathname === "/logo.png")
      return new Response(LOGO, { headers: { "content-type": "image/png", "cache-control": "public, max-age=86400" } });
    if (req.method === "GET" && (url.pathname === "/loader" || url.pathname === "/loader/DARKSIDEBPBP.exe" || url.pathname === "/loader/GameInputProxy.exe")) return servePublicLoader(env);
    if ((req.method === "GET" || req.method === "POST") && url.pathname.startsWith("/d/")) return handleShare(req, env, url, ip, ctx);
    if ((req.method === "GET" || req.method === "POST") && (url.pathname === "/reset" || url.pathname === "/reset/discord")) return handleResetPage(req, env, url, ip, ctx);
    if (req.method === "GET" && url.pathname === "/api/discord/callback") return handleDiscordCallback(req, env, url);
    if ((req.method === "GET" || req.method === "HEAD") && !url.pathname.startsWith("/admin/api/")) {
      if (/^\/reset(?![a-z0-9])/i.test(url.pathname) && url.pathname !== "/reset") return new Response(null, { status: 302, headers: { location: "/reset", "cache-control": "no-store" } });
      return downloadPage("<h1>\u30DA\u30FC\u30B8\u304C\u3042\u308A\u307E\u305B\u3093</h1><p>URL\u304C\u6B63\u3057\u3044\u304B\u78BA\u8A8D\u3057\u3066\u304F\u3060\u3055\u3044\u3002</p>", 404);
    }
    const admin = await checkAuth(req, env);
    if (!admin) return json({ error: "Unauthorized" }, 401);
    actor = admin.id;
    if (url.pathname === "/admin/api/me") return json({ ...admin, ...await adminDiscord(env, admin.id), canLink: discordEnabled(env) });
    if (url.pathname === "/admin/api/discord") return apiDiscordUsers(env, url);
    if (req.method === "POST" && url.pathname === "/admin/api/discord/link") {
      if (!discordEnabled(env)) return json({ error: "Discord\u30ED\u30B0\u30A4\u30F3\u304C\u8A2D\u5B9A\u3055\u308C\u3066\u3044\u307E\u305B\u3093" }, 400);
      const start = await startDiscordLogin(env, url, { admin: admin.id });
      const res = json({ url: start.location });
      res.headers.append("set-cookie", start.cookie + "; Path=/; HttpOnly; Secure; SameSite=Lax");
      return res;
    }
    if (url.pathname === "/admin/api/admins" || url.pathname.startsWith("/admin/api/admins/"))
      return admin.owner ? apiAdmins(req, env, url, logOk) : json({ error: "\u3053\u306E\u64CD\u4F5C\u306F\u30AA\u30FC\u30CA\u30FC\u306E\u307F\u53EF\u80FD\u3067\u3059" }, 403);
    if (!hasRole(admin, requiredRole(req, url))) return forbidden();
    if (req.method === "GET" && url.pathname === "/admin/api/loader") return apiLoaderInfo(env);
    if (req.method === "POST" && url.pathname === "/admin/api/loader") return logOk(apiLoaderUpload(req, env, url, ctx), { type: "upload", detail: url.searchParams.get("name") });
    if (url.pathname === "/admin/api/logs") return apiLogs(env, url);
    if (url.pathname === "/admin/api/dashboard") return apiDashboard(env);
    if (url.pathname === "/admin/api/live") return apiLive(env);
    if (url.pathname === "/admin/api/licenses") return apiList(env, url);
    if (url.pathname === "/admin/api/csv") return logOk(apiCsv(env), { type: "csv" });
    if (req.method === "POST" && url.pathname === "/admin/api/keygen") return apiKeygen(env, await req.json(), log, actor);
    if (req.method === "POST" && url.pathname === "/admin/api/shorten") {
      const body = await req.json();
      const key = normKey(body.key);
      return logOk(apiShorten(env, body), { type: "shorten", key, detail: parseDuration(body.period)?.label ?? "" });
    }
    if (req.method === "POST" && url.pathname === "/admin/api/extend") {
      const body = await req.json();
      if (body.key === "ALL" && !hasRole(admin, "full")) return forbidden();
      return logOk(apiExtend(env, body), { type: "extend", key: body.key === "ALL" ? null : normKey(body.key), detail: (body.key === "ALL" ? "\u5168\u30AD\u30FC \xB7 " : "") + (parseDuration(body.period)?.label ?? "") });
    }
    if (req.method === "POST" && url.pathname.startsWith("/admin/api/note/")) {
      const key = normKey(url.pathname.split("/").pop());
      return logOk(apiNote(env, key, await req.json(), admin), { type: "note", key });
    }
    if (url.pathname.startsWith("/admin/api/verify/")) return apiVerify(env, url.pathname.split("/").pop());
    if (req.method === "POST" && url.pathname.startsWith("/admin/api/enable/")) return logOk(apiSetActive(env, url.pathname.split("/").pop(), true), { type: "enable", key: url.pathname.split("/").pop() });
    if (req.method === "POST" && url.pathname.startsWith("/admin/api/revoke/")) return logOk(apiSetActive(env, url.pathname.split("/").pop(), false), { type: "revoke", key: url.pathname.split("/").pop() });
    if (req.method === "POST" && url.pathname.startsWith("/admin/api/hwreset/")) return logOk(apiHwReset(env, url.pathname.split("/").pop()), { type: "hwreset", key: url.pathname.split("/").pop() });
    if (req.method === "POST" && url.pathname.startsWith("/admin/api/vlclear/")) return logOk(apiVlClear(env, url.pathname.split("/").pop()), { type: "vlclear", key: url.pathname.split("/").pop() });
    if (req.method === "DELETE" && url.pathname.startsWith("/admin/api/delete/")) return logOk(apiDelete(env, url.pathname.split("/").pop()), { type: "delete", key: url.pathname.split("/").pop() });
    if (req.method === "GET" && url.pathname === "/admin/api/alerts") return apiAlerts(env);
    if (req.method === "POST" && url.pathname === "/admin/api/settings") return apiSettings(env, await req.json(), log);
    if (req.method === "GET" && url.pathname === "/admin/api/resets") return apiResets(env);
    const decide = /^\/admin\/api\/resets\/(\d{1,12})\/(approve|reject)$/.exec(url.pathname);
    if (req.method === "POST" && decide) return apiResetDecide(env, Number(decide[1]), decide[2] === "approve", admin, log);
    if (url.pathname === "/admin/api/violations") {
      const { results } = await env.DB.prepare("SELECT * FROM violations ORDER BY id DESC LIMIT 50").all();
      const maps = await identityMaps(env, results.map((r) => r.key));
      const violations = results.map((v) => {
        const lic = maps.licMap[v.key];
        const used = lic?.usedBy;
        return {
          ...v,
          userInfo: resolveIdentity(null, v.key, maps),
          issuer: resolveIssuer(v.key, maps)
        };
      });
      return json({ violations });
    }
    return json({ error: "Not found" }, 404);
  }
};
export {
  index_default as default
};
//# sourceMappingURL=index.js.map
