const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

function hashPasscode(passcode, saltHex) {
  const salt = saltHex || crypto.randomBytes(16).toString("hex");
  const digest = crypto.scryptSync(String(passcode), salt, 32).toString("hex");
  return `${salt}:${digest}`;
}

function verifyPasscode(passcode, storedHash) {
  const parts = String(storedHash || "").split(":");
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const candidate = crypto.scryptSync(String(passcode), salt, 32);
  const expected = Buffer.from(expectedHex, "hex");
  return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
}

function openProxyStore(cfg) {
  fs.mkdirSync(cfg.dataDir, { recursive: true });
  const dbPath = path.join(cfg.dataDir, "zerotrust.db");
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS identities (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS policies (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      path_prefix TEXT NOT NULL,
      allowed_roles TEXT NOT NULL,
      require_device_trust INTEGER NOT NULL DEFAULT 0,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS proxy_audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor TEXT NOT NULL,
      role TEXT NOT NULL,
      method TEXT NOT NULL,
      path TEXT NOT NULL,
      device_posture TEXT NOT NULL,
      decision TEXT NOT NULL,
      reason TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_audit_created ON proxy_audit_log(id DESC);
  `);

  // Seed default operator identity and baseline Zero-Trust route policies idempotently
  const opExists = db.prepare("SELECT id FROM identities WHERE username = ?").get(cfg.operatorUsername);
  if (!opExists) {
    db.prepare(`
      INSERT INTO identities (username, password_hash, role, created_at)
      VALUES (?, ?, 'admin', ?)
    `).run(cfg.operatorUsername, hashPasscode(cfg.operatorPasscode), new Date().toISOString());
  }

  const polCount = db.prepare("SELECT COUNT(*) AS cnt FROM policies").get().cnt;
  if (polCount === 0) {
    const now = new Date().toISOString();
    const insertPol = db.prepare(`
      INSERT INTO policies (id, name, path_prefix, allowed_roles, require_device_trust, enabled, created_at)
      VALUES (?, ?, ?, ?, ?, 1, ?)
    `);
    insertPol.run("pol-customer-data", "Customer Ledger Read", "/api/internal/customer-data", "admin,analyst,secops", 0, now);
    insertPol.run("pol-audit-vault", "Executive Audit Vault (Strict Device Trust)", "/api/internal/audit-vault", "admin,secops", 1, now);
    insertPol.run("pol-telemetry", "Service Health Telemetry", "/api/internal/metrics", "admin,analyst,secops,service", 0, now);
  }

  function createIdentity({ username, passcode, role }) {
    const createdAt = new Date().toISOString();
    const hash = hashPasscode(passcode);
    db.prepare(`
      INSERT INTO identities (username, password_hash, role, created_at)
      VALUES (?, ?, ?, ?)
    `).run(username, hash, role, createdAt);
    return { username, role, createdAt };
  }

  function authenticateIdentity(username, passcode) {
    const row = db.prepare("SELECT username, password_hash, role FROM identities WHERE username = ?").get(username);
    if (!row) return null;
    if (!verifyPasscode(passcode, row.password_hash)) return null;
    return { username: row.username, role: row.role };
  }

  function listPolicies() {
    return db.prepare(`
      SELECT id, name, path_prefix, allowed_roles, require_device_trust, enabled, created_at
      FROM policies ORDER BY length(path_prefix) DESC, created_at DESC
    `).all();
  }

  function createPolicy({ name, pathPrefix, allowedRoles, requireDeviceTrust }) {
    const id = "pol-" + crypto.randomBytes(4).toString("hex");
    const createdAt = new Date().toISOString();
    const rolesCsv = allowedRoles.join(",");
    db.prepare(`
      INSERT INTO policies (id, name, path_prefix, allowed_roles, require_device_trust, enabled, created_at)
      VALUES (?, ?, ?, ?, ?, 1, ?)
    `).run(id, name, pathPrefix, rolesCsv, requireDeviceTrust ? 1 : 0, createdAt);
    return { id, name, pathPrefix, allowedRoles, requireDeviceTrust: Boolean(requireDeviceTrust), enabled: true, createdAt };
  }

  function deletePolicy(id) {
    const info = db.prepare("DELETE FROM policies WHERE id = ?").run(id);
    return info.changes > 0;
  }

  function recordAudit({ actor, role, method, path: reqPath, devicePosture, decision, reason, sourceIp }) {
    db.prepare(`
      INSERT INTO proxy_audit_log (actor, role, method, path, device_posture, decision, reason, source_ip, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(actor, role, method, reqPath, devicePosture, decision, reason, sourceIp, new Date().toISOString());
  }

  function listAudits(limit = 40) {
    return db.prepare(`
      SELECT id, actor, role, method, path, device_posture, decision, reason, source_ip, created_at
      FROM proxy_audit_log ORDER BY id DESC LIMIT ?
    `).all(limit);
  }

  function ping() {
    db.prepare("SELECT 1 AS ok").get();
  }

  function close() {
    db.close();
  }

  return {
    dbPath,
    createIdentity,
    authenticateIdentity,
    listPolicies,
    createPolicy,
    deletePolicy,
    recordAudit,
    listAudits,
    ping,
    close,
  };
}

module.exports = { openProxyStore };
