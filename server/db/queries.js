/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Data-access layer. Every query is parameterized; no user input is ever
 * interpolated into SQL strings.
 */
'use strict';

const crypto = require('crypto');
const { getDb } = require('./connection');
const { DEFAULT_RULES } = require('../engine/rules');
const { hashPassword } = require('../middleware/password');

/* ---------- seed helpers ---------- */

function seedRules() {
  const db = getDb();
  db.exec('BEGIN');
  try {
    const insert = db.prepare(
      'INSERT INTO detection_rules (rule_key, name, category, description, base_score, config_json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(rule_key) DO NOTHING'
    );
    for (const r of DEFAULT_RULES) {
      insert.run(r.rule_key, r.name, r.category, r.description, r.base_score, JSON.stringify(r.config || {}));
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

function seedAdmin(username, password) {
  const db = getDb();
  const existing = db.prepare('SELECT COUNT(*) AS c FROM admins').get().c;
  if (existing > 0) return false;
  const hash = hashPassword(password);
  db.prepare('INSERT INTO admins (username, password_hash, role) VALUES (?, ?, ?)').run(username, hash, 'admin');
  return true;
}

/* ---------- admins & sessions ---------- */

function findAdminByUsername(username) {
  return getDb().prepare('SELECT * FROM admins WHERE username = ?').get(username) || null;
}

function findAdminById(id) {
  return getDb().prepare('SELECT id, username, role, created_at, last_login_at FROM admins WHERE id = ?').get(id) || null;
}

function touchLastLogin(id) {
  getDb().prepare("UPDATE admins SET last_login_at = datetime('now') WHERE id = ?").run(id);
}

function createSession(adminId, maxAgeMs) {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const expires = new Date(Date.now() + maxAgeMs).toISOString();
  getDb().prepare('INSERT INTO sessions (token_hash, admin_id, expires_at) VALUES (?, ?, ?)')
    .run(tokenHash, adminId, expires);
  return token;
}

function findSession(token) {
  if (!token) return null;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  const row = getDb().prepare('SELECT * FROM sessions WHERE token_hash = ?').get(tokenHash);
  if (!row) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) {
    deleteSession(token);
    return null;
  }
  return row;
}

function deleteSession(token) {
  if (!token) return;
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  getDb().prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
}

function purgeExpiredSessions() {
  getDb().prepare("DELETE FROM sessions WHERE expires_at < datetime('now')").run();
}

/* ---------- rules ---------- */

function listRules() {
  const rows = getDb().prepare('SELECT * FROM detection_rules ORDER BY id').all();
  return rows.map((r) => ({ ...r, enabled: !!r.enabled, config: safeParse(r.config_json, {}) }));
}

function getRule(ruleKey) {
  const r = getDb().prepare('SELECT * FROM detection_rules WHERE rule_key = ?').get(ruleKey);
  if (!r) return null;
  return { ...r, enabled: !!r.enabled, config: safeParse(r.config_json, {}) };
}

function updateRule(ruleKey, { enabled, base_score, config }) {
  const sets = [];
  const values = [];
  if (enabled !== undefined) { sets.push('enabled = ?'); values.push(enabled ? 1 : 0); }
  if (base_score !== undefined) { sets.push('base_score = ?'); values.push(base_score); }
  if (config !== undefined) { sets.push('config_json = ?'); values.push(JSON.stringify(config)); }
  if (!sets.length) return getRule(ruleKey);
  sets.push("updated_at = datetime('now')");
  values.push(ruleKey);
  getDb().prepare(`UPDATE detection_rules SET ${sets.join(', ')} WHERE rule_key = ?`).run(...values);
  return getRule(ruleKey);
}

/* ---------- security events ---------- */

function insertEvent(ev) {
  const uid = 'EVT-' + crypto.randomBytes(6).toString('hex').toUpperCase();
  const info = getDb().prepare(
    `INSERT INTO security_events
       (event_uid, category, severity, threat_score, source_ip, method, endpoint, query_string, user_agent, evidence_json, rule_key)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    uid, ev.category, ev.severity, ev.threat_score, ev.sourceIp, ev.method,
    ev.endpoint, ev.queryString || '', ev.userAgent || '',
    JSON.stringify(ev.evidence || []), ev.ruleKey || ''
  );
  return getEventById(Number(info.lastInsertRowid));
}

function getEventById(id) {
  const r = getDb().prepare('SELECT * FROM security_events WHERE id = ?').get(id);
  if (!r) return null;
  return { ...r, evidence: safeParse(r.evidence_json, []) };
}

function listEvents({ category, severity, ip, status, date, limit = 100, offset = 0 } = {}) {
  const where = [];
  const values = [];
  if (category) { where.push('category = ?'); values.push(category); }
  if (severity) { where.push('severity = ?'); values.push(severity); }
  if (ip) { where.push('source_ip LIKE ?'); values.push(`%${ip}%`); }
  if (status) { where.push('status = ?'); values.push(status); }
  if (date) { where.push('date(created_at) = ?'); values.push(date); }
  const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const lim = Math.min(Math.abs(parseInt(limit, 10)) || 100, 500);
  const off = Math.abs(parseInt(offset, 10)) || 0;

  const total = getDb().prepare(`SELECT COUNT(*) AS c FROM security_events ${clause}`).get(...values).c;
  const rows = getDb().prepare(
    `SELECT * FROM security_events ${clause} ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`
  ).all(...values, lim, off);
  return { total, rows: rows.map((r) => ({ ...r, evidence: safeParse(r.evidence_json, []) })) };
}

function updateEventStatus(id, status) {
  getDb().prepare('UPDATE security_events SET status = ? WHERE id = ?').run(status, id);
  return getEventById(id);
}

/* ---------- monitored requests ---------- */

function insertMonitoredRequest({ sourceIp, method, endpoint, status, flagged }) {
  getDb().prepare(
    'INSERT INTO monitored_requests (source_ip, method, endpoint, status, flagged) VALUES (?, ?, ?, ?, ?)'
  ).run(sourceIp, method, endpoint, status || '', flagged ? 1 : 0);
}

function countMonitoredRequests(filters = {}) {
  const where = [];
  const values = [];
  if (filters.from) { where.push('created_at >= ?'); values.push(filters.from); }
  if (filters.to) { where.push('created_at <= ?'); values.push(filters.to); }
  if (filters.flaggedOnly) { where.push('flagged = 1'); }
  const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
  return getDb().prepare(`SELECT COUNT(*) AS c FROM monitored_requests ${clause}`).get(...values).c;
}

/* ---------- IP lists ---------- */

function listIps(listType) {
  const sql = listType
    ? 'SELECT * FROM ip_lists WHERE list_type = ? ORDER BY created_at DESC'
    : 'SELECT * FROM ip_lists ORDER BY created_at DESC';
  return listType ? getDb().prepare(sql).all(listType) : getDb().prepare(sql).all();
}

function addIp({ ip, listType, note, createdBy }) {
  getDb().prepare(
    `INSERT INTO ip_lists (ip, list_type, note, created_by) VALUES (?, ?, ?, ?)
     ON CONFLICT(ip, list_type) DO UPDATE SET note = excluded.note`
  ).run(ip, listType, note || '', createdBy || '');
  return getDb().prepare('SELECT * FROM ip_lists WHERE ip = ? AND list_type = ?').get(ip, listType);
}

function removeIp(id) {
  getDb().prepare('DELETE FROM ip_lists WHERE id = ?').run(id);
}

function ipListState(ip) {
  const rows = getDb().prepare('SELECT list_type FROM ip_lists WHERE ip = ?').all(ip);
  return { allowlisted: rows.some((r) => r.list_type === 'allow'), denylisted: rows.some((r) => r.list_type === 'deny') };
}

/* ---------- audit ---------- */

function audit(actor, action, detail, sourceIp) {
  getDb().prepare('INSERT INTO audit_logs (actor, action, detail, source_ip) VALUES (?, ?, ?, ?)')
    .run(actor || '', action, detail || '', sourceIp || '');
}

function listAudit(limit = 50) {
  return getDb().prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?').all(Math.min(limit, 200));
}

/* ---------- dashboard stats ---------- */

function getOverviewStats() {
  const db = getDb();
  const total = db.prepare('SELECT COUNT(*) AS c FROM monitored_requests').get().c;
  const suspicious = db.prepare('SELECT COUNT(*) AS c FROM monitored_requests WHERE flagged = 1').get().c;
  const incidents = db.prepare('SELECT COUNT(*) AS c FROM security_events').get().c;
  const critical = db.prepare("SELECT COUNT(*) AS c FROM security_events WHERE severity = 'Critical'").get().c;
  const byCategory = db.prepare(
    'SELECT category, COUNT(*) AS c FROM security_events GROUP BY category ORDER BY c DESC'
  ).all();
  const recent = db.prepare('SELECT * FROM security_events ORDER BY created_at DESC, id DESC LIMIT 10').all()
    .map((r) => ({ ...r, evidence: safeParse(r.evidence_json, []) }));
  const hourly = db.prepare(
    `SELECT strftime('%Y-%m-%d %H:00', created_at) AS hour,
            COUNT(*) AS total,
            SUM(flagged) AS flagged
     FROM monitored_requests
     WHERE created_at >= datetime('now', '-24 hours')
     GROUP BY hour ORDER BY hour`
  ).all();
  return { totalRequests: total, suspiciousRequests: suspicious, incidents, criticalAlerts: critical, byCategory, recent, hourly };
}

function countEventsByIpSince(ip, sinceExpr) {
  const row = getDb().prepare(
    'SELECT COUNT(*) AS c FROM security_events WHERE source_ip = ? AND created_at >= datetime(\'now\', ?)'
  ).get(ip, sinceExpr);
  return row ? row.c : 0;
}

function getEventCountsByDay(days = 14) {
  return getDb().prepare(
    `SELECT date(created_at) AS day, COUNT(*) AS c FROM security_events
     WHERE created_at >= datetime('now', ?)
     GROUP BY day ORDER BY day`
  ).all(`-${days} days`);
}

function safeParse(json, fallback) {
  try { return JSON.parse(json); } catch { return fallback; }
}

module.exports = {
  seedRules, seedAdmin,
  findAdminByUsername, findAdminById, touchLastLogin,
  createSession, findSession, deleteSession, purgeExpiredSessions,
  listRules, getRule, updateRule,
  insertEvent, getEventById, listEvents, updateEventStatus,
  insertMonitoredRequest, countMonitoredRequests,
  listIps, addIp, removeIp, ipListState,
  audit, listAudit,
  getOverviewStats, getEventCountsByDay, countEventsByIpSince,
};
