/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Handlers for /api/auth/* — returns true when a route was handled.
 */
'use strict';

const queries = require('../db/queries');
const config = require('../config');
const auth = require('../middleware/auth');
const csrf = require('../middleware/csrf');

function handleAuth(req, res) {
  const p = req.path;
  if (p === '/api/auth/me' && req.method === 'GET') {
    const admin = auth.currentAdmin(req);
    if (!admin) return res.status(401).json({ error: 'Not authenticated' });
    res.json({ username: admin.username, role: admin.role });
    return true;
  }
  if (p === '/api/auth/csrf-token' && req.method === 'GET') {
    const admin = auth.currentAdmin(req);
    if (!admin) return res.status(401).json({ error: 'Not authenticated' });
    res.json({ csrfToken: csrf.issueToken(admin.sessionToken) });
    return true;
  }
  if (p === '/api/auth/login' && req.method === 'POST') {
    const ip = req.ip;
    if (auth.isLockedOut(ip)) {
      res.status(429).json({ error: 'Too many failed attempts. Try again later.' });
      return true;
    }
    const { username, password } = req.body || {};
    if (typeof username !== 'string' || typeof password !== 'string' || !username || !password) {
      res.status(400).json({ error: 'Username and password are required' });
      return true;
    }
    const result = auth.verifyCredentials(username.trim(), password);
    if (!result.ok) {
      auth.recordLoginFailure(ip);
      queries.audit(username, 'login_failed', 'Invalid credentials', ip);
      res.status(401).json({ error: 'Invalid username or password' });
      return true;
    }
    auth.recordLoginSuccess(ip);
    queries.touchLastLogin(result.admin.id);
    const token = queries.createSession(result.admin.id, config.sessionMaxAgeMs);
    auth.setSessionCookie(res, token);
    queries.audit(result.admin.username, 'login', 'Successful login', ip);
    res.json({ username: result.admin.username, role: result.admin.role });
    return true;
  }
  if (p === '/api/auth/logout' && req.method === 'POST') {
    const admin = auth.currentAdmin(req);
    if (admin) {
      queries.deleteSession(admin.sessionToken);
      csrf.revokeToken(admin.sessionToken);
      queries.audit(admin.username, 'logout', 'Logged out', req.ip);
    }
    auth.clearSessionCookie(res);
    res.json({ ok: true });
    return true;
  }
  return false;
}

module.exports = { handleAuth };
