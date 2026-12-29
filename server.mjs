// Render Web Service host for darkside-badge Worker.
// Runs the real worker.js bundle on Node + Turso (libSQL) with D1/KV shims.
import http from "node:http";
import { createClient } from "@libsql/client";

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || "0.0.0.0";
const url = process.env.TURSO_DATABASE_URL;
const authToken = process.env.TURSO_AUTH_TOKEN || undefined;
if (!url) { console.error("TURSO_DATABASE_URL is required"); process.exit(1); }
const client = createClient({ url, authToken });

// ---------- D1 shim over libSQL ----------
class D1Statement {
  constructor(sql, params = []) { this.sql = sql; this.params = params; }
  bind(...params) { return new D1Statement(this.sql, params.map((v) => v === undefined ? null : v)); }
  async first() {
    const rs = await client.execute({ sql: this.sql, args: this.params });
    const row = rs.rows[0];
    return row ? { ...row } : null;
  }
  async all() {
    const rs = await client.execute({ sql: this.sql, args: this.params });
    return { results: rs.rows.map((r) => ({ ...r })), success: true, meta: { changes: 0 } };
  }
  async run() {
    const rs = await client.execute({ sql: this.sql, args: this.params });
    return { success: true, meta: { changes: Number(rs.rowsAffected || 0), last_row_id: Number(rs.lastInsertRowid || 0) } };
  }
}
class D1 {
  prepare(sql) { return new D1Statement(sql); }
  async batch(statements) {
    // libSQL batch preserves order; execute all statements in one write transaction.
    const prepared = statements.map((s) => ({ sql: s.sql, args: s.params }));
    try {
      const results = await client.batch(prepared, "write");
      return results.map((rs, i) => {
        if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(statements[i].sql)) return { results: rs.rows.map((r) => ({ ...r })), success: true, meta: { changes: 0 } };
        return { success: true, meta: { changes: Number(rs.rowsAffected || 0), last_row_id: Number(rs.lastInsertRowid || 0) } };
      });
    } catch (e) {
      // Some DDL/ALTER combinations are rejected inside a batch transaction; run sequentially.
      const out = [];
      for (const s of statements) {
        if (/^\s*(SELECT|PRAGMA|WITH)\b/i.test(s.sql)) out.push(await s.all()); else out.push(await s.run());
      }
      return out;
    }
  }
  async exec(sql) { await client.executeMultiple(sql); }
}

function toBytes(v) {
  if (v == null) return null;
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  if (typeof v === "string") return new TextEncoder().encode(v);
  return new TextEncoder().encode(String(v));
}
function toBuffer(v) {
  if (v == null) return null;
  if (Buffer.isBuffer(v)) return v;
  if (v instanceof Uint8Array) return Buffer.from(v.buffer, v.byteOffset, v.byteLength);
  if (v instanceof ArrayBuffer) return Buffer.from(v);
  if (typeof v === "string") return Buffer.from(v, "utf8");
  return Buffer.from(String(v), "utf8");
}

// ---------- KV shim (table kv_store in Turso) ----------
class KVNamespace {
  constructor(name) { this.name = name; }
  async get(key, opts) {
    const rs = await client.execute({ sql: "SELECT value, metadata, expires_at FROM kv_store WHERE ns = ? AND key = ?", args: [this.name, String(key)] });
    const row = rs.rows[0];
    if (!row) return null;
    if (row.expires_at && Number(row.expires_at) < Date.now()) { await client.execute({ sql: "DELETE FROM kv_store WHERE ns = ? AND key = ?", args: [this.name, String(key)] }); return null; }
    return this._decode(row, opts);
  }
  async getWithMetadata(key, opts) {
    const rs = await client.execute({ sql: "SELECT value, metadata, expires_at FROM kv_store WHERE ns = ? AND key = ?", args: [this.name, String(key)] });
    const row = rs.rows[0];
    if (!row || (row.expires_at && Number(row.expires_at) < Date.now())) return { value: null, metadata: null };
    let metadata = null;
    try { metadata = row.metadata ? JSON.parse(String(row.metadata)) : null; } catch {}
    return { value: this._decode(row, opts), metadata };
  }
  _decode(row, opts) {
    const type = opts && opts.type;
    if (type === "json") { try { return JSON.parse(toBuffer(row.value).toString("utf8")); } catch { return null; } }
    if (type === "arrayBuffer") { const b = toBuffer(row.value); return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength); }
    // KV default type is "text": callers expect a string (e.g. loaderLink token), not a Buffer.
    if (type === "stream") return toBuffer(row.value);
    return toBuffer(row.value).toString("utf8");
  }
  async put(key, value, opts = {}) {
    const buf = toBytes(value);
    const expiresAt = opts.expirationTtl ? Date.now() + opts.expirationTtl * 1000 : (opts.expiration || null);
    const metadata = opts.metadata ? JSON.stringify(opts.metadata) : null;
    await client.execute({ sql: "INSERT INTO kv_store (ns, key, value, metadata, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(ns, key) DO UPDATE SET value = excluded.value, metadata = excluded.metadata, expires_at = excluded.expires_at", args: [this.name, String(key), buf, metadata, expiresAt] });
  }
  async delete(key) { await client.execute({ sql: "DELETE FROM kv_store WHERE ns = ? AND key = ?", args: [this.name, String(key)] }); }
  async list(opts = {}) {
    const prefix = opts.prefix || "";
    const rs = await client.execute({ sql: "SELECT key, metadata, expires_at FROM kv_store WHERE ns = ? AND key LIKE ? ORDER BY key", args: [this.name, prefix.replace(/[%_]/g, (c) => "\\" + c) + "%"] });
    const keys = [];
    for (const r of rs.rows) {
      if (r.expires_at && Number(r.expires_at) < Date.now()) continue;
      let metadata = null;
      try { metadata = r.metadata ? JSON.parse(String(r.metadata)) : null; } catch {}
      keys.push({ name: String(r.key), metadata });
    }
    return { keys, list_complete: true, cursor: "" };
  }
}

// ---------- schema ----------
await client.executeMultiple(`
CREATE TABLE IF NOT EXISTS licenses (
  key TEXT PRIMARY KEY, created_at TEXT, expires_at TEXT, created_by TEXT, used_by TEXT,
  redeemed_at TEXT, active INTEGER NOT NULL DEFAULT 1, hwid TEXT, bound_at TEXT, last_hw_reset TEXT
);
CREATE TABLE IF NOT EXISTS violations (
  id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, at TEXT NOT NULL, hwid TEXT, ip TEXT
);
CREATE INDEX IF NOT EXISTS violations_key ON violations (key, at);
CREATE TABLE IF NOT EXISTS kv_store (
  ns TEXT NOT NULL, key TEXT NOT NULL, value BLOB NOT NULL, metadata TEXT, expires_at INTEGER, PRIMARY KEY (ns, key)
);
`);

const workerEnv = {
  DB: new D1(),
  LOADER_FILES: new KVNamespace("LOADER_FILES"),
  LOADER: new KVNamespace("LOADER"),
  AUTH_PASSWORD: process.env.AUTH_PASSWORD || "",
  DISCORD_TOKEN: process.env.DISCORD_TOKEN || "",
  DISCORD_CLIENT_ID: process.env.DISCORD_CLIENT_ID || "",
  DISCORD_CLIENT_SECRET: process.env.DISCORD_CLIENT_SECRET || "",
  DISCORD_PUBLIC_KEY: process.env.DISCORD_PUBLIC_KEY || "",
  DISCORD_BASE: process.env.DISCORD_BASE || "",
  WEBHOOK_URL: process.env.WEBHOOK_URL || "",
  SUSPECT_DEVICES: process.env.SUSPECT_DEVICES || "2"
};

const mod = await import("./worker-node.mjs");
const worker = mod.default;
const ctx = { waitUntil(promise) { Promise.resolve(promise).catch((e) => console.error("waitUntil failed", e)); }, passThroughOnException() {} };

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === "GET" && (req.url === "/healthz" || req.url === "/ping")) {
      res.writeHead(200, { "content-type": "text/plain", "cache-control": "no-store" });
      res.end("ok");
      return;
    }
    const host = req.headers.host || `127.0.0.1:${PORT}`;
    const url = `http://${host}${req.url}`;
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      if (Array.isArray(v)) for (const x of v) headers.append(k, x); else headers.set(k, v);
    }
    let body = undefined;
    if (req.method !== "GET" && req.method !== "HEAD") {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      body = Buffer.concat(chunks);
    }
    const request = new Request(url, { method: req.method, headers, body });
    const response = await worker.fetch(request, workerEnv, ctx);
    res.statusCode = response.status;
    response.headers.forEach((v, k) => res.setHeader(k, v));
    const buf = Buffer.from(await response.arrayBuffer());
    res.end(req.method === "HEAD" ? undefined : buf);
  } catch (e) {
    console.error("request failed", e);
    res.statusCode = 500;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ error: "internal error" }));
  }
});
server.listen(PORT, HOST, () => console.log(`darkside render server listening on ${HOST}:${PORT}`));
