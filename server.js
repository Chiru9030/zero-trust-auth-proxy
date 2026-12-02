const { createZeroTrustApp } = require("./src/app");

const { app, cfg, store, logger } = createZeroTrustApp();

const server = app.listen(cfg.port, cfg.host, () => {
  logger.info(
    { host: cfg.host, port: cfg.port, baseUrl: cfg.appBaseUrl },
    "zero-trust-auth-proxy v1.0.0 listening"
  );
});

function shutdown(signal) {
  logger.info({ signal }, "shutting down zero-trust proxy gracefully");
  server.close(() => {
    store.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
