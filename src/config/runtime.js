const crypto = require("node:crypto");

function parseIntBounded(raw, fallback, min, max) {
  const num = Number.parseInt(String(raw || ""), 10);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, num));
}

function loadConfig(env = process.env) {
  const host = (env.HOST || "0.0.0.0").trim();
  const port = parseIntBounded(env.PORT, 8080, 1, 65535);
  const dataDir = (env.DATA_DIR || "./data").trim();
  const jwtSecret = (env.JWT_SECRET || "").trim() || crypto.randomBytes(32).toString("hex");
  const proxyApiKey = (env.PROXY_API_KEY || "").trim() || crypto.randomBytes(24).toString("hex");
  const operatorUsername = (env.OPERATOR_USERNAME || "secops-admin").trim();
  const operatorPasscode = (env.OPERATOR_PASSCODE || "").trim() || crypto.randomBytes(16).toString("hex");
  const upstreamTargetUrl = (env.UPSTREAM_TARGET_URL || "").trim();
  const requireDevicePosture = String(env.REQUIRE_DEVICE_POSTURE || "false").trim().toLowerCase() === "true";

  const displayHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : host;
  const appBaseUrl = (env.APP_BASE_URL || "").trim() || `http://${displayHost}:${port}`;

  return {
    host,
    port,
    dataDir,
    jwtSecret,
    proxyApiKey,
    operatorUsername,
    operatorPasscode,
    upstreamTargetUrl,
    requireDevicePosture,
    rateLimitRpm: parseIntBounded(env.RATE_LIMIT_RPM, 120, 10, 2000),
    logLevel: (env.LOG_LEVEL || "info").trim().toLowerCase(),
    appBaseUrl,
  };
}

module.exports = { loadConfig };
