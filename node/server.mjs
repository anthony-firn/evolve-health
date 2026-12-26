#!/usr/bin/env node
// Evolve Health storage node. No dependencies beyond Node.js 22.
//
//   node node/server.mjs                       # node only, on http://127.0.0.1:8787
//   node node/server.mjs --app web --host 0.0.0.0 --data /var/lib/evolve-health
//
// --app also serves the web app itself, so one process (or `docker compose up`) is a complete
// self-hosted Evolve Health. Browsers only allow the app's encryption on https:// or localhost,
// so put a LAN or internet deployment behind HTTPS (see node/README.md).
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { resolve, join, extname, sep } from 'node:path';
import { parseArgs } from 'node:util';
import { StorageNode, NODE_VERSION, DEFAULT_CONFIG } from '../web/src/node/core.mjs';
import { FsKV } from './fs-kv.mjs';

export const APP_CSP = [
  "default-src 'none'", "script-src 'self' 'wasm-unsafe-eval'", "style-src 'self'", "img-src 'self' blob:",
  "media-src 'self' blob:", "connect-src 'self' https: http://localhost:* http://127.0.0.1:*", "worker-src 'self'",
  "manifest-src 'self'", "font-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'none'",
  "frame-ancestors 'none'", "require-trusted-types-for 'script'", 'trusted-types evolve-health',
].join('; ');
export const PERMISSIONS = 'camera=(), geolocation=(), microphone=(self), payment=(), usb=(), interest-cohort=()';

const MIME = {
  '.html': 'text/html; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json', '.wasm': 'application/wasm', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.webp': 'image/webp', '.webmanifest': 'application/manifest+json', '.txt': 'text/plain; charset=utf-8',
};

const KiB = 1024, MiB = 1024 * KiB;

export function createServer({ dataDir, app, allowOrigin = '*', log = false, rateLimit = 1200, trustProxy = false, inflightBytes = 256 * MiB, bodyIdleMs = 30000, ...config }) {
  if (!(inflightBytes > 0)) throw new Error('The limit on request bodies in flight (--inflight-mb) must be a positive number');
  const node = new StorageNode({ kv: new FsKV(resolve(dataDir)), config: { ...config, onError: (e) => console.error(e) } });
  const appRoot = app ? resolve(app) : null;
  const buckets = new Map();
  // Bytes of request bodies received and not yet done with: in total (key ''), and per client address, which
  // may hold a quarter of the total. Counted as they arrive. Not per account: the account a request names is
  // not verified until its body is read, so anyone could charge another person's account.
  const inflight = new Map();
  const perClient = inflightBytes / 4;
  const capOf = (key) => (key ? perClient : inflightBytes);
  const busy = () => Object.assign(new Error('The node is busy receiving other uploads. Try again shortly.'), { status: 503, headers: { 'Retry-After': '10', Connection: 'close' } });

  // Behind a reverse proxy every request arrives from the proxy. With trustProxy the client is the last
  // address the proxy added to X-Forwarded-For; only turn it on when the node is reachable only through it.
  const clientAddress = (req) => (trustProxy && String(req.headers['x-forwarded-for'] || '').split(',').pop().trim()) || req.socket.remoteAddress || '';

  /** The largest body a route accepts, decided from the method and path before any of it is read. */
  function bodyLimit(method, pathname) {
    const [, , area, , sub, item] = pathname.split('/');
    if (area === 'shares' && !sub && method === 'PUT') return node.config.maxShareBytes;
    if (area === 'accounts' && sub === 'inbox') return node.config.inboxMessageBytes;
    if (area === 'accounts' && !sub && method === 'PUT') return 3 * MiB; // sealed keyring up to 2 MiB
    if (area === 'spaces' && !sub && method === 'PUT') return 4 * MiB; // membership document
    if (area === 'spaces' && sub === 'ops') return 16 * MiB;
    if (area === 'spaces' && sub === 'blobs') return item ? 300 * KiB : MiB; // one 256 KiB chunk, or a hash list
    return 64 * KiB;
  }

  /** Before reading a large body, the request must name an account this node knows. */
  async function knownSigner(req) {
    const acct = /^EH1 acct=([A-Za-z0-9_-]{22}),/.exec(req.headers.authorization || '')?.[1];
    return Boolean(acct && await node.kv.has(`account/${acct}`));
  }

  function allowed(ip) {
    const now = Date.now();
    const b = buckets.get(ip) || { tokens: rateLimit, at: now };
    b.tokens = Math.min(rateLimit, b.tokens + (Math.max(0, now - b.at) / 60000) * rateLimit); // a clock set back takes nothing away
    b.at = now;
    buckets.set(ip, b);
    if (buckets.size > 10000) for (const [k, v] of buckets) if (now - v.at > 60000) buckets.delete(k); // idle a minute: full again
    if (buckets.size > 100000) buckets.clear();
    if (b.tokens < 1) return false;
    b.tokens -= 1;
    return true;
  }

  function cors(req, res) {
    res.setHeader('Access-Control-Allow-Origin', allowOrigin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'authorization, content-type, eh-expires, eh-node-code, eh-pin-hash, eh-share-pin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, PUT, POST, DELETE, OPTIONS');
    res.setHeader('Access-Control-Expose-Headers', 'eh-expires');
    res.setHeader('Access-Control-Max-Age', '600');
    if (req.headers['access-control-request-private-network'] === 'true') res.setHeader('Access-Control-Allow-Private-Network', 'true');
  }

  /** Read a body up to `limit`, counting each chunk for `held.keys` before keeping it; a body that stops arriving is dropped. */
  async function readBody(req, limit, held) {
    const chunks = [];
    let size = 0;
    const stalled = setTimeout(() => req.destroy(Object.assign(new Error('Request body stalled'), { status: 408 })), bodyIdleMs);
    try {
      for await (const chunk of req) {
        stalled.refresh();
        size += chunk.length;
        if (size > limit) throw Object.assign(new Error('Body too large'), { status: 413, headers: { Connection: 'close' } });
        if (held.keys.some((k) => (inflight.get(k) || 0) + chunk.length > capOf(k))) throw busy();
        for (const k of held.keys) inflight.set(k, (inflight.get(k) || 0) + chunk.length);
        held.bytes += chunk.length;
        chunks.push(chunk);
      }
    } finally {
      clearTimeout(stalled);
    }
    const buf = Buffer.concat(chunks);
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }

  async function serveApp(req, res, pathname) {
    let rel;
    try { rel = decodeURIComponent(pathname).replace(/^\/+/, ''); } catch { res.writeHead(400, { 'Content-Type': 'text/plain' }).end('Bad request'); return; }
    let file = resolve(appRoot, rel);
    if (file !== appRoot && !file.startsWith(appRoot + sep)) { res.writeHead(404).end(); return; }
    try {
      if ((await stat(file)).isDirectory()) file = join(file, 'index.html');
      const body = await readFile(file);
      const type = MIME[extname(file)] || 'application/octet-stream';
      res.writeHead(200, {
        'Content-Type': type, 'Cache-Control': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': APP_CSP, 'Permissions-Policy': PERMISSIONS, 'Cross-Origin-Opener-Policy': 'same-origin',
      });
      res.end(req.method === 'HEAD' ? undefined : body);
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
    }
  }

  const server = http.createServer(async (req, res) => {
    const started = Date.now();
    let area = ''; // the start of the path, for log lines: ids stay out of the log
    const held = { keys: [], bytes: 0 }; // this request's part of `inflight`
    res.on('finish', () => { if (log) console.log(`${req.method} ${area} ${res.statusCode} ${Date.now() - started}ms`); });
    try {
      // Everything taken from the request, the URL too, is handled inside this try: a throw outside it would end the process.
      if (!URL.canParse(req.url, 'http://node')) throw Object.assign(new Error('Bad request URL'), { status: 400 });
      const url = new URL(req.url, 'http://node');
      area = url.pathname.split('/').slice(0, 3).join('/');
      if (url.pathname.startsWith('/v1/')) {
        cors(req, res);
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        if (req.method === 'OPTIONS') { res.writeHead(204).end(); return; }
        if (!allowed(clientAddress(req))) { res.writeHead(429, { 'Content-Type': 'application/json' }).end('{"error":"Too many requests"}'); return; }
        const limit = Math.min(bodyLimit(req.method, url.pathname), perClient);
        const refuse = (status, error) => res.writeHead(status, { 'Content-Type': 'application/json', Connection: 'close' }).end(JSON.stringify({ error }));
        if (Number(req.headers['content-length'] || 0) > limit) { refuse(413, 'Body too large'); return; }
        // Registration is the one large body that comes from an account the node does not know yet.
        if (limit > MiB && !url.pathname.startsWith('/v1/accounts/') && !await knownSigner(req)) { refuse(401, 'Signed request from a registered account required'); return; }
        // Nothing is set aside for a body before its bytes arrive, but one that cannot fit now is refused unread.
        held.keys = ['', `ip:${clientAddress(req)}`];
        const size = Number(req.headers['content-length'] || 0) || (req.headers['transfer-encoding'] ? 1 : 0);
        if (size && held.keys.some((k) => (inflight.get(k) || 0) + size > capOf(k))) throw busy();
        const out = await node.handle({ method: req.method, path: url.pathname + url.search, headers: req.headers, body: await readBody(req, limit, held) });
        for (const [k, v] of Object.entries(out.headers || {})) res.setHeader(k, v);
        if (out.bytes) res.writeHead(out.status, { 'Content-Type': 'application/octet-stream' }).end(out.bytes);
        else res.writeHead(out.status, { 'Content-Type': 'application/json' }).end(JSON.stringify(out.json));
        return;
      }
      if (appRoot && (req.method === 'GET' || req.method === 'HEAD')) { await serveApp(req, res, url.pathname); return; }
      res.writeHead(404, { 'Content-Type': 'text/plain' }).end(`Evolve Health node ${NODE_VERSION}. API under /v1/.`);
    } catch (err) {
      if (!res.headersSent) res.writeHead(err.status || 500, { 'Content-Type': 'application/json', ...err.headers }).end(JSON.stringify({ error: err.status ? err.message : 'Internal error' }));
      if (err.code === 'ECONNRESET') console.error(`${req.method} ${area} aborted by the client`); // not a node fault: one line, no stack
      else if (!err.status) console.error(err);
    } finally {
      if (held.bytes) for (const k of held.keys) { const left = inflight.get(k) - held.bytes; if (left > 0) inflight.set(k, left); else inflight.delete(k); }
    }
  });
  server.inflight = () => Object.fromEntries(inflight); // body bytes held, '' for the total
  server.headersTimeout = 20000; // request line and headers
  server.requestTimeout = 300000; // the whole request, body included (the Node.js default)
  return server;
}

export function main(args = process.argv.slice(2)) {
  const env = process.env;
  const { values } = parseArgs({
    args,
    options: {
      port: { type: 'string', default: env.EH_PORT || '8787' },
      host: { type: 'string', default: env.EH_HOST || '127.0.0.1' },
      data: { type: 'string', default: env.EH_DATA || './evolve-health-data' },
      name: { type: 'string', default: env.EH_NAME || 'Evolve Health node' },
      registration: { type: 'string', default: env.EH_REGISTRATION || 'open' },
      code: { type: 'string', multiple: true, default: (env.EH_CODES || '').split(',').filter(Boolean) },
      'quota-mb': { type: 'string', default: env.EH_QUOTA_MB || '2048' },
      'inflight-mb': { type: 'string', default: env.EH_INFLIGHT_MB || '256' },
      app: { type: 'string', default: env.EH_APP || '' },
      'allow-origin': { type: 'string', default: env.EH_ALLOW_ORIGIN || '*' },
      log: { type: 'boolean', default: env.EH_LOG === '1' },
      'trust-proxy': { type: 'boolean', default: env.EH_TRUST_PROXY === '1' },
      'public-url': { type: 'string', default: env.EH_PUBLIC_URL || '' }, // how apps address this node
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log('Usage: node node/server.mjs [--port 8787] [--host 127.0.0.1] [--data DIR] [--app web] [--registration open|code --code SECRET] [--quota-mb 2048] [--inflight-mb 256] [--public-url URL] [--trust-proxy] [--log]');
    return;
  }
  if (!['open', 'code'].includes(values.registration)) throw new Error('--registration must be open or code');
  if (values.registration === 'code' && !values.code.length) throw new Error('--registration code needs at least one --code');
  // A quarter of --inflight-mb is the most one client address may hold, so it is also the largest body taken:
  // it must fit a share of the size /v1/info states, the largest body clients send.
  const leastInflightMb = (4 * DEFAULT_CONFIG.maxShareBytes) / MiB;
  if (!(Number(values['inflight-mb']) >= leastInflightMb)) throw new Error(`--inflight-mb must be at least ${leastInflightMb}: one client address may hold a quarter of it, and a quarter must fit the largest upload, a ${DEFAULT_CONFIG.maxShareBytes / MiB} MiB share`);
  const server = createServer({
    dataDir: values.data, app: values.app || null, allowOrigin: values['allow-origin'], log: values.log, trustProxy: values['trust-proxy'],
    name: values.name, registration: values.registration, registrationCodes: values.code, publicUrl: values['public-url'] ? new URL(values['public-url']).origin : undefined,
    quotaBytes: Number(values['quota-mb']) * 1024 * 1024, inflightBytes: Number(values['inflight-mb']) * 1024 * 1024,
  });
  server.listen(Number(values.port), values.host, () => {
    const where = `http://${values.host === '0.0.0.0' ? 'localhost' : values.host}:${values.port}`;
    console.log(`Evolve Health node ${NODE_VERSION} on ${where} (data in ${resolve(values.data)})`);
    if (values.app) console.log(`App: ${where}/`);
    if (!values['public-url']) {
      console.warn('No --public-url: as the home node of a profile whose membership document does not name it by id yet, this node cannot tell it is the home node. Set --public-url to the address devices use for it.');
    }
  });
  const stop = () => server.close(() => process.exit(0));
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (import.meta.url === `file://${process.argv[1]}`) main();
