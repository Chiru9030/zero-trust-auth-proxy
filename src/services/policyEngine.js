function evaluateZeroTrustPolicy({ policies, reqPath, user, devicePosture, enforceGlobalPosture }) {
  if (!user || !user.sub) {
    return {
      allow: false,
      statusCode: 401,
      decision: "DENY_UNAUTHENTICATED",
      reason: "Missing or invalid Zero-Trust cryptographic identity token",
      matchedPolicy: null,
    };
  }

  const normalizedPosture = String(devicePosture || "unknown").trim().toLowerCase();
  const activePolicies = policies.filter((p) => p.enabled === 1 && reqPath.startsWith(p.path_prefix));
  const matched = activePolicies.length > 0 ? activePolicies[0] : null;

  if (!matched) {
    return {
      allow: false,
      statusCode: 403,
      decision: "DENY_DEFAULT_IMPLICIT",
      reason: `Zero-Trust default deny: no explicit policy permits path ${reqPath}`,
      matchedPolicy: null,
    };
  }

  const allowedRoles = String(matched.allowed_roles)
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);

  if (!allowedRoles.includes(String(user.role || "").toLowerCase())) {
    return {
      allow: false,
      statusCode: 403,
      decision: "DENY_RBAC_FORBIDDEN",
      reason: `Role '${user.role}' is not authorized by policy '${matched.name}' (requires: ${allowedRoles.join(", ")})`,
      matchedPolicy: matched,
    };
  }

  const requiresDevice = matched.require_device_trust === 1 || enforceGlobalPosture;
  if (requiresDevice && normalizedPosture !== "managed-verified") {
    return {
      allow: false,
      statusCode: 403,
      decision: "DENY_DEVICE_POSTURE",
      reason: `Policy '${matched.name}' requires verified endpoint attestation (X-Device-Posture: managed-verified)`,
      matchedPolicy: matched,
    };
  }

  return {
    allow: true,
    statusCode: 200,
    decision: "ALLOW_VERIFIED",
    reason: `Identity '${user.sub}' (${user.role}) verified against '${matched.name}'`,
    matchedPolicy: matched,
  };
}

module.exports = { evaluateZeroTrustPolicy };
