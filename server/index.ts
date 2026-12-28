import express, { type Request, Response, NextFunction } from "express";
import { createServer } from "http";
import { createHash, timingSafeEqual } from "node:crypto";
import { registerRoutes } from "./routes";
import { setupVite, serveStatic, log } from "./vite";

const HOST = process.env.HOST || "127.0.0.1";
const PORT = Number(process.env.PORT || 4000);
const DASHBOARD_PASSWORD = process.env.DASHBOARD_PASSWORD || "";

function isLoopbackHost(host: string): boolean {
  return host === "127.0.0.1" || host === "localhost" || host === "::1";
}

if (!isLoopbackHost(HOST) && !DASHBOARD_PASSWORD) {
  console.error(
    `Refusing to listen on non-loopback host "${HOST}" without DASHBOARD_PASSWORD. ` +
      "Set DASHBOARD_PASSWORD or bind HOST=127.0.0.1.",
  );
  process.exit(1);
}

function passwordsMatch(candidate: string, expected: string): boolean {
  const actualHash = createHash("sha256").update(candidate).digest();
  const expectedHash = createHash("sha256").update(expected).digest();
  return timingSafeEqual(actualHash, expectedHash);
}

const app = express();

// This dashboard proxies node admin credentials and controls, so it must not
// be reachable unauthenticated. If DASHBOARD_PASSWORD is set, require HTTP
// Basic auth (any username) for every route. If it is unset, the process only
// listens on loopback (enforced above).
if (DASHBOARD_PASSWORD) {
  app.use((req, res, next) => {
    const header = req.headers.authorization || "";
    const match = /^Basic\s+(.+)$/i.exec(header);
    if (match) {
      const decoded = Buffer.from(match[1], "base64").toString("utf8");
      const separator = decoded.indexOf(":");
      if (separator >= 0) {
        const password = decoded.slice(separator + 1);
        if (passwordsMatch(password, DASHBOARD_PASSWORD)) return next();
      }
    }
    res.setHeader("WWW-Authenticate", 'Basic realm="meshlink operator dashboard", charset="UTF-8"');
    res.status(401).json({ error: "Authentication required" });
  });
}

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

app.use((req, res, next) => {
  const start = Date.now();
  const path = req.path;
  let capturedJsonResponse: Record<string, any> | undefined = undefined;

  const originalResJson = res.json;
  res.json = function (bodyJson, ...args) {
    capturedJsonResponse = bodyJson;
    return originalResJson.apply(res, [bodyJson, ...args]);
  };

  res.on("finish", () => {
    const duration = Date.now() - start;
    if (path.startsWith("/api")) {
      let logLine = `${req.method} ${path} ${res.statusCode} in ${duration}ms`;
      if (capturedJsonResponse) {
        logLine += ` :: ${JSON.stringify(capturedJsonResponse)}`;
      }

      if (logLine.length > 80) {
        logLine = logLine.slice(0, 79) + "…";
      }

      log(logLine);
    }
  });

  next();
});

(async () => {
  const server = createServer(app);

  registerRoutes(app);

  app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
    const status = err.status || err.statusCode || 500;
    const message = err.message || "Internal Server Error";

    res.status(status).json({ message });
    throw err;
  });

  if (app.get("env") === "development") {
    await setupVite(app, server);
  } else {
    serveStatic(app);
  }

  server.listen({ port: PORT, host: HOST }, () => {
    const auth = DASHBOARD_PASSWORD ? "auth required" : "no auth (loopback only)";
    log(`serving on ${HOST}:${PORT} (${auth})`);
  });
})();
