/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Double-submit CSRF protection for cookie-authenticated mutating requests.
 * A per-session token is issued via /api/csrf-token and must be echoed in
 * the X-CSRF-Token header. Tokens are stored server-side hashed per session.
 */
'use strict';

const crypto = require('crypto');

const tokens = new Map(); // sessionTokenHash -> csrfTokenHash

function hash(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }

function issueToken(sessionToken) {
  const token = crypto.randomBytes(24).toString('hex');
  tokens.set(hash(sessionToken), hash(token));
  return token;
}

function validateToken(sessionToken, presented) {
  if (!sessionToken || !presented) return false;
  const expected = tokens.get(hash(sessionToken));
  if (!expected) return false;
  const a = Buffer.from(expected);
  const b = Buffer.from(hash(presented));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function revokeToken(sessionToken) {
  if (sessionToken) tokens.delete(hash(sessionToken));
}

function csrfProtection(req, res, next) {
  const method = req.method.toUpperCase();
  if (['GET', 'HEAD', 'OPTIONS'].includes(method)) return next();
  // Login has no session yet; it is protected by lockout + SameSite cookie.
  if (req.path === '/api/auth/login') return next();

  const admin = req.admin;
  const presented = req.get('x-csrf-token');
  if (!admin || !validateToken(admin.sessionToken, presented)) {
    return res.status(403).json({ error: 'Invalid or missing CSRF token' });
  }
  next();
}

module.exports = { issueToken, validateToken, revokeToken, csrfProtection };
