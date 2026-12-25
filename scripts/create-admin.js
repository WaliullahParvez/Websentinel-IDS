/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Usage: node scripts/create-admin.js <username> <password>
 */
'use strict';

const { getDb, closeDb } = require('../server/db/connection');
const { hashPassword } = require('../server/middleware/password');

const [, , username, password] = process.argv;
if (!username || !password || password.length < 10) {
  console.error('Usage: node scripts/create-admin.js <username> <password-of-at-least-10-chars>');
  process.exit(1);
}

const db = getDb();
const existing = db.prepare('SELECT id FROM admins WHERE username = ?').get(username);
if (existing) {
  console.error(`Admin "${username}" already exists.`);
  closeDb();
  process.exit(1);
}
db.prepare('INSERT INTO admins (username, password_hash, role) VALUES (?, ?, ?)')
  .run(username, hashPassword(password), 'admin');
console.log(`Admin "${username}" created.`);
closeDb();
