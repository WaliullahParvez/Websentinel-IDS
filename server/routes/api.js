/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Authenticated dashboard API handlers. Authentication and CSRF checks
 * are enforced in index.js before these run; role checks happen inline.
 */
'use strict';

const queries = require('../db/queries');

const IP_RE = /^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-fA-F:]+$/;
const STATUSES = ['open', 'reviewing', 'resolved', 'ignored'];

function actor(req) { return req.admin ? req.admin.username : ''; }
function isAdmin(req) { return req.admin && req.admin.role === 'admin'; }

function forbidden(res) { res.status(403).json({ error: 'Insufficient permissions' }); }

function handleApi(req, res) {
  const p = req.path;
  const m = req.method;

  if (p === '/api/stats/overview' && m === 'GET') {
    res.json(queries.getOverviewStats());
    return true;
  }
  if (p === '/api/stats/events-by-day' && m === 'GET') {
    const days = Math.min(Math.max(parseInt(req.query.days, 10) || 14, 1), 90);
    res.json(queries.getEventCountsByDay(days));
    return true;
  }
  if (p === '/api/events' && m === 'GET') {
    const { category, severity, ip, status, date, limit, offset } = req.query;
    if (status && !STATUSES.includes(status)) { res.status(400).json({ error: 'Invalid status filter' }); return true; }
    const result = queries.listEvents({
      category: category || undefined, severity: severity || undefined,
      ip: ip || undefined, status: status || undefined, date: date || undefined,
      limit: limit ? parseInt(limit, 10) : 100, offset: offset ? parseInt(offset, 10) : 0,
    });
    res.json(result);
    return true;
  }
  const evMatch = p.match(/^\/api\/events\/(\d+)$/);
  if (evMatch && m === 'GET') {
    const ev = queries.getEventById(parseInt(evMatch[1], 10));
    if (!ev) { res.status(404).json({ error: 'Event not found' }); return true; }
    res.json(ev);
    return true;
  }
  const statusMatch = p.match(/^\/api\/events\/(\d+)\/status$/);
  if (statusMatch && m === 'PATCH') {
    const id = parseInt(statusMatch[1], 10);
    const { status } = req.body || {};
    if (!STATUSES.includes(status)) { res.status(400).json({ error: 'Invalid status' }); return true; }
    const ev = queries.updateEventStatus(id, status);
    if (!ev) { res.status(404).json({ error: 'Event not found' }); return true; }
    queries.audit(actor(req), 'event_status', `Event ${ev.event_uid} -> ${status}`, req.ip);
    res.json(ev);
    return true;
  }
  if (p === '/api/rules' && m === 'GET') {
    res.json(queries.listRules());
    return true;
  }
  const ruleMatch = p.match(/^\/api\/rules\/([\w-]+)$/);
  if (ruleMatch && m === 'PATCH') {
    if (!isAdmin(req)) { forbidden(res); return true; }
    const key = ruleMatch[1];
    const { enabled, base_score, config } = req.body || {};
    const existing = queries.getRule(key);
    if (!existing) { res.status(404).json({ error: 'Unknown rule' }); return true; }
    const patch = {};
    if (typeof enabled === 'boolean') patch.enabled = enabled;
    if (Number.isInteger(base_score) && base_score >= 0 && base_score <= 100) patch.base_score = base_score;
    if (config && typeof config === 'object' && !Array.isArray(config)) {
      const merged = { ...existing.config, ...config };
      if (merged.patterns !== undefined) {
        if (!Array.isArray(merged.patterns) || merged.patterns.some(s => typeof s !== 'string')) {
          res.status(400).json({ error: 'patterns must be an array of strings' });
          return true;
        }
        merged.patterns = merged.patterns.slice(0, 200);
      }
      patch.config = merged;
    }
    const updated = queries.updateRule(key, patch);
    queries.audit(actor(req), 'rule_update', `Rule ${key} updated`, req.ip);
    res.json(updated);
    return true;
  }
  if (p === '/api/ips' && m === 'GET') {
    res.json(queries.listIps(req.query.type || undefined));
    return true;
  }
  if (p === '/api/ips' && m === 'POST') {
    if (!isAdmin(req)) { forbidden(res); return true; }
    const { ip, list_type, note } = req.body || {};
    if (typeof ip !== 'string' || !IP_RE.test(ip.trim())) {
      res.status(400).json({ error: 'A valid IP address is required' });
      return true;
    }
    if (!['allow', 'deny'].includes(list_type)) {
      res.status(400).json({ error: "list_type must be 'allow' or 'deny'" });
      return true;
    }
    const row = queries.addIp({
      ip: ip.trim(), listType: list_type,
      note: typeof note === 'string' ? note.slice(0, 200) : '',
      createdBy: actor(req),
    });
    queries.audit(actor(req), 'ip_add', `${list_type}list ${ip}`, req.ip);
    res.status(201).json(row);
    return true;
  }
  const ipMatch = p.match(/^\/api\/ips\/(\d+)$/);
  if (ipMatch && m === 'DELETE') {
    if (!isAdmin(req)) { forbidden(res); return true; }
    queries.removeIp(parseInt(ipMatch[1], 10));
    queries.audit(actor(req), 'ip_remove', `Removed ip entry ${ipMatch[1]}`, req.ip);
    res.json({ ok: true });
    return true;
  }
  if (p === '/api/settings' && m === 'GET') {
    const config = require('../config');
    res.json({
      env: config.env, eventScoreThreshold: config.eventScoreThreshold,
      sessionMaxAgeMs: config.sessionMaxAgeMs, trustProxy: config.trustProxy,
    });
    return true;
  }
  if (p === '/api/audit' && m === 'GET') {
    if (!isAdmin(req)) { forbidden(res); return true; }
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 200);
    res.json(queries.listAudit(limit));
    return true;
  }
  if (p === '/api/monitored-requests/count' && m === 'GET') {
    res.json({ count: queries.countMonitoredRequests({ flaggedOnly: req.query.flagged === '1' }) });
    return true;
  }
  return false;
}

module.exports = { handleApi };
