/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const rootDir = path.join(__dirname, '..', '..');

// Load .env into process.env without external dependencies (lines starting with # or empty ignored).
function loadEnv () {
  const envPath = path.join(rootDir, '.env');
  try {
    const contents = fs.readFileSync(envPath, 'utf8');
    const lines = contents.split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq < 0) continue;
      const key = trimmed.slice(0, eq).trim();
      let val = trimmed.slice(eq + 1).trim();
      if (val.length >= 2 && val[0] === '"' && val[val.length - 1] === '"') val = val.slice(1, -1);
      if (!(key in process.env)) process.env[key] = val;
    }
  } catch {
    // .env is optional; defaults apply.
  }
}

loadEnv();

function intFromEnv(name, fallback) {
  const v = parseInt(process.env[name], 10);
  return Number.isFinite(v) ? v : fallback;
}

const config = {
  rootDir,
  env: process.env.NODE_ENV || 'development',
  port: intFromEnv('PORT', 3000),
  trustProxy: process.env.TRUST_PROXY === 'true',
  // PUBLIC_MODE=true opens the dashboard read-only to everyone (no login).
  // All mutating actions remain disabled; set false to require admin login.
  publicMode: process.env.PUBLIC_MODE === 'true',
  sessionSecret: process.env.SESSION_SECRET || 'dev-only-secret-change-in-production-0123456789',
  sessionMaxAgeMs: intFromEnv('SESSION_MAX_AGE_MS', 1000 * 60 * 60 * 8), // 8h
  eventScoreThreshold: intFromEnv('EVENT_SCORE_THRESHOLD', 20),
  bodyLimit: process.env.BODY_LIMIT || '256kb',
  dbPath: process.env.DB_PATH ? path.resolve(process.env.DB_PATH) : path.join(rootDir, 'data', 'websentinel.db'),
  admin: {
    username: process.env.ADMIN_USERNAME || 'admin',
    password: process.env.ADMIN_PASSWORD || 'ChangeMe!12345',
  },
};

if (config.env === 'production' && config.sessionSecret.includes('dev-only')) {
  console.warn('[websentinel] WARNING: SESSION_SECRET is not set in production. Set a long random value in .env');
}

module.exports = config;
