/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * SQLite schema. All application queries against these tables use
 * parameterized statements (see server/db/queries.js).
 */
'use strict';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS admins (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'admin' CHECK (role IN ('admin','viewer')),
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS detection_rules (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_key     TEXT NOT NULL UNIQUE,
  name         TEXT NOT NULL,
  category     TEXT NOT NULL,
  description  TEXT NOT NULL DEFAULT '',
  enabled      INTEGER NOT NULL DEFAULT 1,
  base_score   INTEGER NOT NULL DEFAULT 30,
  config_json  TEXT NOT NULL DEFAULT '{}',
  updated_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS security_events (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  event_uid      TEXT NOT NULL UNIQUE,
  category       TEXT NOT NULL,
  severity       TEXT NOT NULL CHECK (severity IN ('Low','Medium','High','Critical')),
  threat_score   INTEGER NOT NULL,
  source_ip      TEXT NOT NULL,
  method         TEXT NOT NULL,
  endpoint       TEXT NOT NULL,
  query_string   TEXT NOT NULL DEFAULT '',
  user_agent     TEXT NOT NULL DEFAULT '',
  evidence_json  TEXT NOT NULL DEFAULT '[]',
  rule_key       TEXT NOT NULL DEFAULT '',
  status         TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','reviewing','resolved','ignored')),
  created_at     TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS monitored_requests (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  source_ip  TEXT NOT NULL,
  method     TEXT NOT NULL,
  endpoint   TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT '',
  flagged    INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS ip_lists (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ip         TEXT NOT NULL,
  list_type  TEXT NOT NULL CHECK (list_type IN ('allow','deny')),
  note       TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (ip, list_type)
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor      TEXT NOT NULL DEFAULT '',
  action     TEXT NOT NULL,
  detail     TEXT NOT NULL DEFAULT '',
  source_ip  TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  admin_id   INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_created  ON security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_category ON security_events(category);
CREATE INDEX IF NOT EXISTS idx_events_ip       ON security_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_requests_created ON monitored_requests(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_requests_ip     ON monitored_requests(source_ip);
CREATE INDEX IF NOT EXISTS idx_audit_created   ON audit_logs(created_at DESC);
`;

module.exports = { SCHEMA };
