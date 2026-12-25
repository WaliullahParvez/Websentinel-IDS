/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * SQLite database connection. Uses Node 22's built-in node:sqlite module
 * so the application runs with no native build step. All queries are
 * parameterized (see server/db/queries.js).
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const config = require('../config');
const { SCHEMA } = require('./schema');

let db = null;

function getDb() {
  if (db) return db;
  fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
  db = new DatabaseSync(config.dbPath);
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  db.exec(SCHEMA);
  return db;
}

function closeDb() {
  if (db) {
    db.close();
    db = null;
  }
}

module.exports = { getDb, closeDb };
