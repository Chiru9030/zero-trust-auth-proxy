const crypto = require("node:crypto");

function b64Url(input) {
  return Buffer.from(input).toString("base64url");
}

function constantTimeMatch(a, b) {
  const bufA = Buffer.from(String(a || ""));
  const bufB = Buffer.from(String(b || ""));
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createAuthHelpers(cfg) {
  function issueJwt(username, role) {
    const header = b64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
    const payload = b64Url(
      JSON.stringify({
        sub: username,
        role,
        iss: "zero-trust-auth-proxy",
        exp: Math.floor(Date.now() / 1000) + 4 * 3600,
      })
    );
    const sig = crypto.createHmac("sha256", cfg.jwtSecret).update(`${header}.${payload}`).digest("base64url");
    return `${header}.${payload}.${sig}`;
  }

  function verifyJwt(token) {
    const parts = String(token || "").split(".");
    if (parts.length !== 3) return null;
    const [hdr, pay, sig] = parts;
    const expected = crypto.createHmac("sha256", cfg.jwtSecret).update(`${hdr}.${pay}`).digest("base64url");
    if (!constantTimeMatch(sig, expected)) return null;
    try {
      const claims = JSON.parse(Buffer.from(pay, "base64url").toString("utf8"));
      if (typeof claims.exp !== "number" || Math.floor(Date.now() / 1000) > claims.exp) {
        return null;
      }
      return claims;
    } catch {
      return null;
    }
  }

  function extractIdentity(req) {
    const apiKey = req.get("X-API-Key");
    if (apiKey && constantTimeMatch(apiKey.trim(), cfg.proxyApiKey)) {
      return { sub: "service-api-key", role: "admin" };
    }
    const authHeader = req.get("Authorization") || "";
    if (authHeader.toLowerCase().startsWith("bearer ")) {
      return verifyJwt(authHeader.slice(7).trim());
    }
    return null;
  }

  function requireAdmin(req, res, next) {
    const identity = extractIdentity(req);
    if (!identity) {
      return res.status(401).json({ error: "Authentication required (Bearer JWT or X-API-Key)" });
    }
    if (identity.role !== "admin" && identity.role !== "secops") {
      return res.status(403).json({ error: "Insufficient privilege: admin or secops role required" });
    }
    req.user = identity;
    return next();
  }

  return { issueJwt, verifyJwt, extractIdentity, requireAdmin };
}

module.exports = { createAuthHelpers };
