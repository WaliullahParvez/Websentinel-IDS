/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Application entry point. Built on Node's http module with zero external
 * dependencies: security headers, request monitoring, session auth, CSRF,
 * dashboard API, and an authenticated WebSocket live feed.
 */
'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');

const config = require('./config');
const queries = require('./db/queries');
const { BehaviorTracker } = require('./engine/behavior');
const { normalizeRequest } = require('./engine/normalize');
const { runDetection } = require('./engine/detector');
const eventService = require('./services/eventService');
const auth = require('./middleware/auth');
const csrf = require('./middleware/csrf');
const { Req, Res, readBody, parseLimit } = require('./http/router');
const { securityHeaders } = require('./http/security');
const wsHttp = require('./http/websocket');
const { handleAuth } = require('./routes/auth');
const { handleApi } = require('./routes/api');

const behavior = new BehaviorTracker();
const STATIC_PREFIXES = ['/css/', '/js/'];
const STATIC_TYPES = {
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function serveStatic(req, res) {
  const root = config.rootDir;
  const publicDir = path.join(root, 'public');
  const rel = req.path.slice(1); // strip leading /
  const file = path.resolve(publicDir, rel);
  if (!file.startsWith(publicDir)) { res.status(404).send('Not found'); return true; }
  fs.readFile(file, (err, data) => {
    if (err) { res.status(404).send('Not found'); return; }
    const ext = path.extname(file).toLowerCase();
    res.set('Content-Type', STATIC_TYPES[ext] || 'application/octet-stream');
    res.send(data);
  });
  return true;
}

function servePage(res, filename) {
  const file = path.join(config.rootDir, 'public', filename);
  fs.readFile(file, (err, data) => {
    if (err) { res.status(500).send('Internal server error'); return; }
    res.set('Content-Type', 'text/html; charset=utf-8');
    res.send(data);
  });
}

function sessionAdmin(req) {
  const token = req.cookies && req.cookies[auth.COOKIE_NAME];
  if (!token) return null;
  const session = queries.findSession(token);
  if (!session) return null;
  return queries.findAdminById(session.admin_id);
}

function inspectRequest(req, resLike, ip) {
  try {
    const rules = queries.listRules();
    const normalized = normalizeRequest({
      method: req.method, path: req.path, originalUrl: req.originalUrl,
      query: req.query, body: req.body, headers: req.headers,
    });
    const statusCode = resLike.statusCode;
    const failedAuth = statusCode === 401;
    if (failedAuth) behavior.recordFailedLogin(ip);
    if (statusCode === 404) behavior.recordNotFound(ip, req.path);
    const ipState = queries.ipListState(ip);
    const hits = ipState.allowlisted ? [] : runDetection(normalized, rules, behavior, ip, { statusCode, failedAuth });
    queries.insertMonitoredRequest({
      sourceIp: ip, method: req.method, endpoint: req.path,
      status: String(statusCode), flagged: hits.length > 0,
    });
    if (hits.length) eventService.recordEvent({ hits, normalized, sourceIp: ip });
  } catch (err) {
    console.error('[websentinel] inspection error:', err.message);
  }
}

function handleRequest(rawReq, rawRes) {
  const req = new Req(rawReq);
  const res = new Res(rawRes);
  securityHeaders(res);

  const isStatic = STATIC_PREFIXES.some(p => req.path.startsWith(p)) || req.path === '/favicon.ico';
  const isWsUpgrade = rawReq.headers.upgrade && String(rawReq.headers.upgrade).toLowerCase() === 'websocket';

  readBody(rawReq, parseLimit(config.bodyLimit)).then(({ body, tooLarge, malformed }) => {
    if (tooLarge) { res.status(413).json({ error: 'Request body too large' }); return; }
    if (malformed) { res.status(400).json({ error: 'Malformed request body' }); return; }
    req.body = body;

    if (!isWsUpgrade) {
      const ip = req.ip;
      if (!isStatic) behavior.recordRequest(ip);
      const finish = () => { if (!isStatic) inspectRequest(req, res, ip); };
      rawRes.once('finish', finish);
    }

    dispatch(req, res);
  }).catch(() => {
    try { res.status(500).json({ error: 'Internal server error' }); } catch {}
  });
}

function dispatch(req, res) {
  const p = req.path;

  // --- WebSocket (handled in upgrade event below normally) ---
  if (p === '/ws') { res.status(426).json({ error: 'Upgrade required' }); return; }

  // --- Auth routes (no session required except /me, handled inside) ---
  if (p.startsWith('/api/auth/')) {
    if (handleAuth(req, res)) return;
    res.status(404).json({ error: 'Not found' });
    return;
  }

  // --- Dashboard API (session + CSRF enforced here) ---
  if (p.startsWith('/api/')) {
    if (config.publicMode) {
      // Public read-only demo: reads are open, all writes are refused.
      if (p === '/api/meta' && req.method === 'GET') {
        res.json({ publicMode: true, readOnly: true });
        return;
      }
      if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
        res.status(403).json({ error: 'Read-only demo: changes are disabled' });
        return;
      }
      if (handleApi(req, res)) return;
      res.status(404).json({ error: 'Not found' });
      return;
    }
    const admin = auth.currentAdmin(req);
    if (!admin) { res.status(401).json({ error: 'Authentication required' }); return; }
    req.admin = admin;
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      const presented = req.get('x-csrf-token');
      if (!csrf.validateToken(admin.sessionToken, presented)) {
        res.status(403).json({ error: 'Invalid or missing CSRF token' });
        return;
      }
    }
    if (handleApi(req, res)) return;
    res.status(404).json({ error: 'Not found' });
    return;
  }

  // --- Pages ---
  if (p === '/login') {
    if (config.publicMode) { res.redirect('/'); return; }
    if (auth.currentAdmin(req)) { res.redirect('/'); return; }
    servePage(res, 'login.html');
    return;
  }
  if (p === '/') {
    if (!config.publicMode && !auth.currentAdmin(req)) { res.redirect('/login'); return; }
    servePage(res, 'index.html');
    return;
  }

  // --- Static ---
  if (STATIC_PREFIXES.some(pre => p.startsWith(pre))) { serveStatic(req, res); return; }

  // --- Demo echo target (used by the test suite / operator verification) ---
  if (p === '/demo/ping') {
    if (req.method === 'GET') res.json({ ok: true, echo: req.query.q || '' });
    else if (req.method === 'POST') res.json({ ok: true, echo: (req.body && req.body.q) || '' });
    else res.status(405).json({ error: 'Method not allowed' });
    return;
  }

  res.status(404).send('Not found');
}

function startServer() {
  queries.seedRules();
  const created = queries.seedAdmin(config.admin.username, config.admin.password);
  if (created) console.log(`[websentinel] Bootstrap admin created: ${config.admin.username}`);
  queries.purgeExpiredSessions();

  const server = http.createServer(handleRequest);

  server.on('upgrade', (rawReq, socket) => {
    const url = new URL(rawReq.url || '/', 'http://localhost');
    const pathOnly = url.pathname;
    if (pathOnly !== '/ws') { socket.destroy(); return; }
    const pseudoReq = { headers: rawReq.headers, cookies: {} };
    const { parseCookies } = require('./http/router');
    pseudoReq.cookies = parseCookies(rawReq.headers.cookie);
    wsHttp.handleUpgrade(rawReq, socket, (r) => {
      const token = (parseCookies(r.headers.cookie))[auth.COOKIE_NAME];
      if (!token) return null;
      const session = queries.findSession(token);
      if (!session) return null;
      return queries.findAdminById(session.admin_id);
    }, (conn, closed, admin) => {
      if (closed) eventService.unregisterClient(conn);
      else {
        eventService.registerClient(conn);
        try { conn.send(JSON.stringify({ type: 'hello', username: admin ? admin.username : 'Guest' })); } catch {}
      }
    });
  });

  server.listen(config.port, () => {
    console.log(`WebSentinel IDS listening on http://localhost:${config.port} (${config.env})`);
  });
  return server;
}

if (require.main === module) { startServer(); }

module.exports = { startServer, handleRequest, behavior };
