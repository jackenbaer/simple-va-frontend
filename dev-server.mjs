// Minimal development server without dependencies (Node >= 20):
// serves ./public and forwards the simple-va API (/v1.0.0/...) to the
// backend, so frontend and API share one origin. simple-va answers no CORS
// requests, so in production put a reverse proxy in front of both
// (see deploy/nginx.conf).
//
//   SIMPLE_VA_BACKEND=http://localhost:8080 PORT=3000 node dev-server.mjs
//
// For a backend with a self-signed certificate set NODE_EXTRA_CA_CERTS.

import http from "node:http";
import https from "node:https";
import { readFile } from "node:fs/promises";
import { extname, join, resolve, sep } from "node:path";

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "127.0.0.1";
const BACKEND = new URL(process.env.SIMPLE_VA_BACKEND || "http://localhost:8080");
const ROOT = resolve(import.meta.dirname, "public");

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
};

// The page may only talk to its own origin and the OIDC provider
// (discovery and token endpoint, which can live on another origin).
async function contentSecurityPolicy() {
  const connect = new Set(["'self'"]);
  try {
    const settings = JSON.parse(await readFile(join(ROOT, "settings.json"), "utf8"));
    if (settings.oidc_issuer_url) {
      const issuer = settings.oidc_issuer_url.replace(/\/+$/, "");
      connect.add(new URL(issuer).origin);
      const disco = await (await fetch(issuer + "/.well-known/openid-configuration")).json();
      if (disco.token_endpoint) connect.add(new URL(disco.token_endpoint).origin);
    }
  } catch (e) {
    console.warn("CSP: could not read the OIDC provider (" + e.message + "); only 'self' is allowed");
  }
  return "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
    "connect-src " + [...connect].join(" ") + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
}

const CSP = await contentSecurityPolicy();

function securityHeaders(res) {
  res.setHeader("Content-Security-Policy", CSP);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cache-Control", "no-store");
}

function proxy(req, res) {
  const target = new URL(req.url, BACKEND);
  const client = target.protocol === "https:" ? https : http;
  const upstream = client.request(target, {
    method: req.method,
    headers: { ...req.headers, host: target.host },
  }, (up) => {
    res.writeHead(up.statusCode, up.headers);
    up.pipe(res);
  });
  upstream.on("error", (e) => {
    if (!res.headersSent) res.writeHead(502, { "Content-Type": "text/plain" });
    res.end("simple-va backend not reachable at " + BACKEND.origin + ": " + e.message);
  });
  req.pipe(upstream);
}

async function serveStatic(req, res) {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, { Allow: "GET, HEAD" }).end();
    return;
  }
  let path;
  try {
    path = decodeURIComponent(new URL(req.url, "http://x").pathname);
  } catch {
    res.writeHead(400).end();
    return;
  }
  if (path.endsWith("/")) path += "index.html";
  const file = resolve(ROOT, "." + path);
  if (!file.startsWith(ROOT + sep)) {
    res.writeHead(404).end();
    return;
  }
  try {
    const data = await readFile(file);
    securityHeaders(res);
    res.writeHead(200, { "Content-Type": TYPES[extname(file)] || "application/octet-stream" });
    res.end(req.method === "HEAD" ? undefined : data);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain" }).end("Not found");
  }
}

http.createServer((req, res) => {
  if (req.url.startsWith("/v1.0.0/")) proxy(req, res);
  else serveStatic(req, res);
}).listen(PORT, HOST, () => {
  console.log(`simple-va frontend on http://${HOST === "0.0.0.0" ? "localhost" : HOST}:${PORT}/ -> API ${BACKEND.origin}`);
});
