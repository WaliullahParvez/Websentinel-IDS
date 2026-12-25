/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Session authentication. Sessions are opaque random tokens stored hashed
 * (SHA-256) in SQLite; the cookie carries only the raw token. Cookie flags:
 * HttpOnly, SameSite=Lax, Secure in production.
 */
'use strict';

const queries = require('../db/queries');
const config = require('../config');
const { verifyPassword, hashPassword } = require('./password');

const COOKIE_NAME = 'ws_session';

// In-memory login throttling: ip -> { failures, lockUntil }
const loginAttempts = new Map();
const MAX_FAILURES = 5;
const LOCK_MS = 15 * 60 * 1000;

function isLockedOut(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec) return false;
  if (rec.lockUntil && Date.now() < rec.lockUntil) return true;
  if (rec.lockUntil && Date.now() >= rec.lockUntil) loginAttempts.delete(ip);
  return false;
}

function recordLoginFailure(ip) {
  const rec = loginAttempts.get(ip) || { failures: 0, lockUntil: 0 };
  rec.failures += 1;
  if (rec.failures >= MAX_FAILURES) rec.lockUntil = Date.now() + LOCK_MS;
  loginAttempts.set(ip, rec);
}

function recordLoginSuccess(ip) {
  loginAttempts.delete(ip);
}

function setSessionCookie(res, token) {
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.env === 'production',
    maxAge: config.sessionMaxAgeMs,
    path: '/',
  });
}

function clearSessionCookie(res) {
  res.clearCookie(COOKIE_NAME, { httpOnly: true, sameSite: 'lax', path: '/' });
}

/** Resolve the current admin from the session cookie (null if anonymous). */
function currentAdmin(req) {
  const token = req.cookies && req.cookies[COOKIE_NAME];
  if (!token) return null;
  const session = queries.findSession(token);
  if (!session) return null;
  const admin = queries.findAdminById(session.admin_id);
  if (!admin) return null;
  return { ...admin, sessionToken: token };
}

function requireAuth(req, res, next) {
  const admin = currentAdmin(req);
  if (!admin) {
    if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Authentication required' });
    return res.redirect('/login');
  }
  req.admin = admin;
  next();
}

function requireRole(role) {
  return (req, res, next) => {
    if (!req.admin || req.admin.role !== role) {
      return res.status(403).json({ error: 'Insufficient permissions' });
    }
    next();
  };
}

/**
 * Verify credentials. Returns { ok, admin?, reason? }.
 * Uses a dummy scrypt hash for unknown users to blunt timing attacks.
 */
function verifyCredentials(username, password) {
  const admin = queries.findAdminByUsername(username);
  // A real scrypt hash of a random password, used as a timing-attack decoy.
  const DUMMY_HASH = 'scrypt$16384$8$1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  const hash = admin ? admin.password_hash : DUMMY_HASH;
  const ok = verifyPassword(password, hash);
  if (!admin || !ok) return { ok: false };
  return { ok: true, admin };
}

module.exports = {
  COOKIE_NAME, isLockedOut, recordLoginFailure, recordLoginSuccess,
  setSessionCookie, clearSessionCookie, currentAdmin, requireAuth, requireRole,
  verifyCredentials, _loginAttempts: loginAttempts,
};
