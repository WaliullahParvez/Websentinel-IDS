/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Initializes the SQLite database: schema, default detection rules and
 * the bootstrap administrator (if none exists). Safe to re-run.
 */
'use strict';

const config = require('../server/config');
const queries = require('../server/db/queries');
const { closeDb } = require('../server/db/connection');

queries.seedRules();
const created = queries.seedAdmin(config.admin.username, config.admin.password);
console.log(created
  ? `Database initialized. Bootstrap admin "${config.admin.username}" created.`
  : 'Database initialized. Admin already exists; seed skipped.');
closeDb();
