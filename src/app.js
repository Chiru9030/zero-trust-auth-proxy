const path = require("node:path");
const crypto = require("node:crypto");
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const pino = require("pino");

const { loadConfig } = require("./config/runtime");
const { openProxyStore } = require("./config/sqliteStore");
const { createAuthHelpers } = require("./middleware/auth");
const { loginSchema, registerSchema, policySchema, evaluateSchema } = require("./middleware/validate");
const { evaluateZeroTrustPolicy } = require("./services/policyEngine");

function createZeroTrustApp(overrides = {}) {
  const cfg = Object.assign({}, loadConfig(), overrides);
  const store = overrides.store || openProxyStore(cfg);
  const auth = createAuthHelpers(cfg);
  const logger = pino({ level: cfg.logLevel || "info" });

  const app = express();
  app.disable("x-powered-by");

  app.use(
    helmet({
      frameguard: { action: "deny" },
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          "default-src": ["'self'"],
          "script-src": ["'self'"],
          "style-src": ["'self'"],
          "img-src": ["'self'", "data:"],
          "connect-src": ["'self'"],
          "frame-ancestors": ["'none'"],
        },
      },
      referrerPolicy: { policy: "no-referrer" },
    })
  );

  app.use(express.json({ limit: "128kb" }));

  const limiter = rateLimit({
    windowMs: 60 * 1000,
    max: cfg.rateLimitRpm,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Zero-Trust proxy rate threshold exceeded." },
  });
  app.use("/api/", limiter);

  app.use((req, res, next) => {
    res.setHeader("X-Request-ID", crypto.randomBytes(6).toString("hex"));
    next();
  });

  function healthHandler(req, res) {
    try {
      store.ping();
      return res.json({
        status: "ok",
        service: "zero-trust-auth-proxy",
        version: "v1.0.0",
        enforceGlobalPosture: cfg.requireDevicePosture,
      });
    } catch (err) {
      logger.error({ err }, "health probe failed");
      return res.status(503).json({ status: "degraded", error: "sqlite unavailable" });
    }
  }

  app.get("/healthz", healthHandler);
  app.get("/readyz", healthHandler);
  app.get("/api/health", healthHandler);

  app.post("/api/auth/login", (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid credentials payload" });
    }
    const user = store.authenticateIdentity(parsed.data.username, parsed.data.passcode);
    if (!user) {
      store.recordAudit({
        actor: parsed.data.username,
        role: "anonymous",
        method: "POST",
        path: "/api/auth/login",
        devicePosture: req.get("X-Device-Posture") || "unknown",
        decision: "DENY_INVALID_CREDENTIALS",
        reason: "scrypt password verification failed",
        sourceIp: req.ip || "unknown",
      });
      return res.status(401).json({ error: "Invalid username or passcode" });
    }
    const token = auth.issueJwt(user.username, user.role);
    store.recordAudit({
      actor: user.username,
      role: user.role,
      method: "POST",
      path: "/api/auth/login",
      devicePosture: req.get("X-Device-Posture") || "unknown",
      decision: "ISSUED_JWT",
      reason: "Identity verified via scrypt",
      sourceIp: req.ip || "unknown",
    });
    return res.json({ token, username: user.username, role: user.role, expiresIn: 14400 });
  });

  app.post("/api/auth/register", auth.requireAdmin, (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Validation failed" });
    }
    try {
      const created = store.createIdentity(parsed.data);
      return res.status(201).json(created);
    } catch {
      return res.status(409).json({ error: "Identity username already exists" });
    }
  });

  app.get("/api/policies", auth.requireAdmin, (req, res) => {
    return res.json({ policies: store.listPolicies() });
  });

  app.post("/api/policies", auth.requireAdmin, (req, res) => {
    const parsed = policySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid policy definition" });
    }
    const pol = store.createPolicy(parsed.data);
    return res.status(201).json(pol);
  });

  app.delete("/api/policies/:id", auth.requireAdmin, (req, res) => {
    const removed = store.deletePolicy(req.params.id);
    if (!removed) return res.status(404).json({ error: "Policy not found" });
    return res.json({ deleted: true, id: req.params.id });
  });

  app.get("/api/audit-logs", auth.requireAdmin, (req, res) => {
    return res.json({ logs: store.listAudits(50) });
  });

  app.post("/api/proxy/evaluate", (req, res) => {
    const parsed = evaluateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid simulation payload" });
    }
    const identity = auth.extractIdentity(req);
    const result = evaluateZeroTrustPolicy({
      policies: store.listPolicies(),
      reqPath: parsed.data.path,
      user: identity,
      devicePosture: parsed.data.devicePosture,
      enforceGlobalPosture: cfg.requireDevicePosture,
    });
    store.recordAudit({
      actor: identity?.sub || "anonymous",
      role: identity?.role || "none",
      method: parsed.data.method,
      path: parsed.data.path,
      devicePosture: parsed.data.devicePosture,
      decision: result.decision,
      reason: result.reason,
      sourceIp: req.ip || "unknown",
    });
    return res.status(result.statusCode).json(result);
  });

  // Protected Zero-Trust Gateway PEP middleware for /api/internal/*
  app.use("/api/internal", async (req, res, next) => {
    const fullPath = `/api/internal${req.path === "/" ? "" : req.path}`;
    const identity = auth.extractIdentity(req);
    const posture = req.get("X-Device-Posture") || "unknown";
    const result = evaluateZeroTrustPolicy({
      policies: store.listPolicies(),
      reqPath: fullPath,
      user: identity,
      devicePosture: posture,
      enforceGlobalPosture: cfg.requireDevicePosture,
    });

    store.recordAudit({
      actor: identity?.sub || "anonymous",
      role: identity?.role || "none",
      method: req.method,
      path: fullPath,
      devicePosture: posture,
      decision: result.decision,
      reason: result.reason,
      sourceIp: req.ip || "unknown",
    });

    if (!result.allow) {
      return res.status(result.statusCode).json({
        error: result.reason,
        decision: result.decision,
      });
    }

    req.user = identity;
    req.ztDecision = result;

    if (cfg.upstreamTargetUrl) {
      try {
        const upstreamUrl = new URL(fullPath, cfg.upstreamTargetUrl);
        const upstreamRes = await fetch(upstreamUrl, {
          method: req.method,
          headers: {
            "X-ZeroTrust-User": identity.sub,
            "X-ZeroTrust-Role": identity.role,
          },
          signal: AbortSignal.timeout(4000),
        });
        const text = await upstreamRes.text();
        return res.status(upstreamRes.status).send(text);
      } catch (err) {
        logger.warn({ err, fullPath }, "upstream forwarding error");
        return res.status(502).json({ error: "Upstream target unreachable" });
      }
    }

    return next();
  });

  app.get("/api/internal/customer-data", (req, res) => {
    res.json({
      gatewayDecision: req.ztDecision.decision,
      verifiedIdentity: req.user,
      classification: "CONFIDENTIAL_TENANT_LEDGER",
      records: [
        { tenant: "acme-fin", tier: "enterprise", region: "us-east-1", mfaEnforced: true },
        { tenant: "northstar-health", tier: "regulated", region: "eu-central-1", mfaEnforced: true },
      ],
    });
  });

  app.get("/api/internal/audit-vault", (req, res) => {
    res.json({
      gatewayDecision: req.ztDecision.decision,
      verifiedIdentity: req.user,
      recentAuditCount: store.listAudits(10).length,
      deviceAttestation: "managed-verified",
    });
  });

  app.get("/api/internal/metrics", (req, res) => {
    res.json({
      gatewayDecision: req.ztDecision.decision,
      verifiedIdentity: req.user,
      uptimeSeconds: Math.floor(process.uptime()),
    });
  });

  const publicDir = path.join(__dirname, "..", "public");
  app.use(express.static(publicDir));

  app.use((req, res, next) => {
    if (req.path.startsWith("/api/")) {
      return res.status(404).json({ error: "API route not found" });
    }
    return res.sendFile(path.join(publicDir, "index.html"));
  });

  app.use((err, req, res, next) => {
    logger.error({ err }, "unhandled zero-trust gateway error");
    if (res.headersSent) return next(err);
    return res.status(err.status || 500).json({ error: "Internal server error" });
  });

  return { app, cfg, store, logger };
}

module.exports = { createZeroTrustApp };
