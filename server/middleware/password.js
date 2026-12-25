/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Password hashing using Node's built-in scrypt (no external dependency).
 * Format: scrypt$N$r$p$saltB64$hashB64  (parameters embedded for future upgrades).
 * Verification is constant-time.
 */
'use strict';

const crypto = require('crypto');

const N = 16384;   // CPU/memory cost
const r = 8;       // block size
const p = 1;       // parallelization
const KEYLEN = 64; // derived key length (bytes)
const SALT_LEN = 16;

function hashPassword(password) {
  const salt = crypto.randomBytes(SALT_LEN);
  const derived = crypto.scryptSync(password, salt, KEYLEN, { N, r, p });
  return ['scrypt', N, r, p, salt.toString('base64'), derived.toString('base64')].join('$');
}

function verifyPassword(password, stored) {
  try {
    const parts = String(stored || '').split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const n = parseInt(parts[1], 10);
    const rr = parseInt(parts[2], 10);
    const pp = parseInt(parts[3], 10);
    const salt = Buffer.from(parts[4], 'base64');
    const expected = Buffer.from(parts[5], 'base64');
    if (!salt.length || !expected.length) return false;
    const derived = crypto.scryptSync(password, salt, expected.length, { N: n, r: rr, p: pp });
    return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
  } catch {
    return false;
  }
}

module.exports = { hashPassword, verifyPassword };
