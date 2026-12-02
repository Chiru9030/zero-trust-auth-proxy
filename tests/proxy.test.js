const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const events = require("node:events");

const { createZeroTrustApp } = require("../src/app");
const { openProxyStore } = require("../src/config/sqliteStore");

async function startServer(app) {
  const server = app.listen(0, "127.0.0.1");
  await events.once(server, "listening");
  const { port } = server.address();
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

test("Zero-Trust PDP enforces authentication, RBAC, device posture, and SQLite durability", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zt-proxy-test-"));
  const cfgOverrides = {
    dataDir: tmpDir,
    jwtSecret: "test-zt-jwt-secret-32-chars-ok!",
    proxyApiKey: "test-zt-proxy-api-key-32-chars!",
    operatorUsername: "secops-admin",
    operatorPasscode: "ZeroTrust#Test2026!",
    logLevel: "silent",
  };

  const { app, store, cfg } = createZeroTrustApp(cfgOverrides);
  const { server, baseUrl } = await startServer(app);
  let storeClosed = false;

  try {
    // 1. Health & security headers
    const hRes = await fetch(`${baseUrl}/readyz`);
    assert.equal(hRes.status, 200);
    assert.equal(hRes.headers.get("x-frame-options"), "DENY");
    assert.equal(hRes.headers.get("x-content-type-options"), "nosniff");

    // 2. Unauthenticated internal route blocked with 401
    const unauth = await fetch(`${baseUrl}/api/internal/customer-data`);
    assert.equal(unauth.status, 401);

    // 3. Invalid login rejected cleanly
    const badLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "secops-admin", passcode: "WrongPasscode!" }),
    });
    assert.equal(badLogin.status, 401);

    // 4. Valid scrypt login issues signed JWT
    const okLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: cfg.operatorUsername, passcode: cfg.operatorPasscode }),
    });
    assert.equal(okLogin.status, 200);
    const { token } = await okLogin.json();
    assert.ok(token);

    // 5. Customer data permitted for admin
    const custRes = await fetch(`${baseUrl}/api/internal/customer-data`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(custRes.status, 200);
    const custBody = await custRes.json();
    assert.equal(custBody.gatewayDecision, "ALLOW_VERIFIED");

    // 6. Strict audit vault denies untrusted endpoint posture with 403
    const untrustedVault = await fetch(`${baseUrl}/api/internal/audit-vault`, {
      headers: { Authorization: `Bearer ${token}`, "X-Device-Posture": "untrusted" },
    });
    assert.equal(untrustedVault.status, 403);

    // 7. Managed verified device passes Zero-Trust PDP
    const trustedVault = await fetch(`${baseUrl}/api/internal/audit-vault`, {
      headers: { Authorization: `Bearer ${token}`, "X-Device-Posture": "managed-verified" },
    });
    assert.equal(trustedVault.status, 200);

    // 8. Policy creation persists across SQLite reopen
    const polRes = await fetch(`${baseUrl}/api/policies`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Billing Enclave",
        pathPrefix: "/api/internal/billing",
        allowedRoles: ["admin"],
        requireDeviceTrust: true,
      }),
    });
    assert.equal(polRes.status, 201);

    store.close();
    storeClosed = true;
    const reopened = openProxyStore(cfg);
    assert.ok(reopened.listPolicies().some((p) => p.path_prefix === "/api/internal/billing"));
    reopened.close();
  } finally {
    if (!storeClosed) store.close();
    server.closeAllConnections();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Zod policy validator enforces internal prefix & valid fields", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zt-val-test-"));
  const { app, store, cfg } = createZeroTrustApp({
    dataDir: tmpDir,
    proxyApiKey: "test-zt-proxy-api-key-32-chars!",
    logLevel: "silent",
  });
  const { server, baseUrl } = await startServer(app);

  try {
    const res = await fetch(`${baseUrl}/api/policies`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": cfg.proxyApiKey },
      body: JSON.stringify({ name: "Bad", pathPrefix: "/public", allowedRoles: ["admin"] }),
    });
    assert.equal(res.status, 400);
  } finally {
    store.close();
    server.closeAllConnections();
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
