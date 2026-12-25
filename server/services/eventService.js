/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Event service: turns detection hits into persisted security events and
 * broadcasts them to authenticated WebSocket clients. Suspicious activity
 * is recorded as an indicator — never presented as a confirmed compromise.
 */
'use strict';

const queries = require('../db/queries');
const { scoreHits } = require('../engine/scoring');

const clients = new Set();

function registerClient(ws) { clients.add(ws); }
function unregisterClient(ws) { clients.delete(ws); }

function broadcast(payload) {
  const message = JSON.stringify(payload);
  for (const ws of clients) {
    if (!ws.closed) {
      try { ws.send(message); } catch { /* client gone */ }
    }
  }
}

function repeatCountLastHour(ip) {
  try {
    return queries.countEventsByIpSince(ip, '-1 hour');
  } catch {
    return 0;
  }
}

/**
 * Persist an event for the given hits (if score meets threshold) and notify clients.
 * Returns the stored event or null when below threshold / no hits.
 */
function recordEvent({ hits, normalized, sourceIp }) {
  if (!hits || !hits.length) return null;
  const config = require('../config');
  const { score, severity, primary } = scoreHits(hits, { repeatCount: repeatCountLastHour(sourceIp) });
  if (score < config.eventScoreThreshold) return null;

  const event = queries.insertEvent({
    category: primary.category,
    severity,
    threat_score: score,
    sourceIp,
    method: normalized.method,
    endpoint: normalized.path,
    queryString: normalized.queryString,
    userAgent: String(normalized.headers['user-agent'] || '').slice(0, 300),
    evidence: hits.map((h) => ({
      label: h.label, matched: h.matched, field: h.field, evidence: h.evidence, score: h.score,
    })),
    ruleKey: primary.ruleKey,
  });

  broadcast({ type: 'event', event });
  broadcast({ type: 'stats' });
  return event;
}

module.exports = { registerClient, unregisterClient, broadcast, recordEvent, repeatCountLastHour };
