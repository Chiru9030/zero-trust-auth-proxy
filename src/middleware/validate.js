const { z } = require("zod");

const loginSchema = z.object({
  username: z.string().trim().min(2).max(64),
  passcode: z.string().min(6).max(256),
});

const registerSchema = z.object({
  username: z.string().trim().min(3).max(64).regex(/^[a-zA-Z0-9._-]+$/),
  passcode: z.string().min(8).max(256),
  role: z.enum(["analyst", "secops", "service", "admin"]).optional().default("analyst"),
});

const policySchema = z.object({
  name: z.string().trim().min(3).max(100),
  pathPrefix: z.string().trim().min(2).max(128).startsWith("/api/internal/"),
  allowedRoles: z.array(z.enum(["admin", "secops", "analyst", "service"])).min(1),
  requireDeviceTrust: z.boolean().optional().default(false),
});

const evaluateSchema = z.object({
  method: z.enum(["GET", "POST", "PUT", "DELETE"]).optional().default("GET"),
  path: z.string().trim().min(1).max(200),
  devicePosture: z.enum(["managed-verified", "untrusted", "unknown"]).optional().default("unknown"),
});

module.exports = { loginSchema, registerSchema, policySchema, evaluateSchema };
