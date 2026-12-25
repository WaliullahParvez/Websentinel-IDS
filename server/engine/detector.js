/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Intrusion detection engine. Pattern checks run against normalized
 * request data; behavioural checks use the BehaviorTracker. Multiple
 * indicators can fire on one request — scores accumulate (capped at 100)
 * and every hit carries human-readable evidence.
 */
'use strict';

const { REFERER_SENSITIVE } = require('./context');
const { excerpt } = require('./normalize');

const SENSITIVE_PATH_HINTS = ['/login', '/admin', '/auth', '/account', '/checkout', '/payment'];

function runDetection(normalized, rules, behavior, sourceIp, outcome) {
  const hits = [];
  const { haystacks, method, path } = normalized;
  const outcomeInfo = outcome || {};

  const patternHit = (rule, fields, label) => {
    const patterns = (rule.config && rule.config.patterns) || [];
    for (const field of fields) {
      const text = haystacks[field];
      for (const p of patterns) {
        const needle = String(p).toLowerCase();
        if (needle && text.includes(needle)) {
          hits.push({
            ruleKey: rule.rule_key, category: rule.category,
            label, matched: p, field,
            evidence: `${label} indicator "${p}" found in request ${field}: ${excerpt(text, needle)}`,
            score: rule.base_score,
          });
          return;
        }
      }
    }
  };

  const byKey = {};
  for (const r of rules) if (r.enabled) byKey[r.rule_key] = r;

  // 1. SQL Injection — inspect query, body and path
  if (byKey.sqli) patternHit(byKey.sqli, ['query', 'body', 'path'], 'SQL injection');

  // 2. XSS — inspect query/body/path; script-ish content in path counts too
  if (byKey.xss) patternHit(byKey.xss, ['query', 'body', 'path'], 'Cross-site scripting');

  // 3. Path Traversal — path primarily, plus query values
  if (byKey.path_traversal) patternHit(byKey.path_traversal, ['path', 'query'], 'Path traversal');

  // 4. Command Injection — query/body indicators
  if (byKey.command_injection) patternHit(byKey.command_injection, ['query', 'body'], 'Command injection');

  // 5. Brute-Force Login — repeated failed auth outcomes
  if (byKey.brute_force && behavior) {
    const cfg = byKey.brute_force.config || {};
    const maxFailures = cfg.max_failures || 5;
    const windowS = cfg.window_seconds || 300;
    const count = behavior.failedLoginCount(sourceIp, windowS);
    if (outcomeInfo.failedAuth && count >= maxFailures) {
      hits.push({
        ruleKey: 'brute_force', category: byKey.brute_force.category,
        label: 'Brute-force login',
        matched: `${count} failed login attempts`,
        field: 'behaviour',
        evidence: `${count} failed authentication attempts from ${sourceIp} within ${windowS}s (threshold ${maxFailures}).`,
        score: byKey.brute_force.base_score,
      });
    }
  }

  // 6. Directory Enumeration — distinct 404 paths in window
  if (byKey.directory_enumeration && behavior) {
    const cfg = byKey.directory_enumeration.config || {};
    const maxDistinct = cfg.max_distinct_404 || 12;
    const windowS = cfg.window_seconds || 60;
    const count = behavior.distinctNotFoundCount(sourceIp, windowS);
    if (outcomeInfo.statusCode === 404 && count >= maxDistinct) {
      hits.push({
        ruleKey: 'directory_enumeration', category: byKey.directory_enumeration.category,
        label: 'Directory enumeration',
        matched: `${count} distinct missing paths`,
        field: 'behaviour',
        evidence: `${count} distinct paths returned 404 for ${sourceIp} within ${windowS}s (threshold ${maxDistinct}).`,
        score: byKey.directory_enumeration.base_score,
      });
    }
  }

  // 7. Suspicious User-Agent
  if (byKey.suspicious_user_agent) {
    const cfg = byKey.suspicious_user_agent.config || {};
    const ua = haystacks.userAgent;
    const patterns = cfg.patterns || [];
    const isSensitive = SENSITIVE_PATH_HINTS.some((h) => path.toLowerCase().includes(h));
    let matched = null;
    if (!ua && isSensitive && cfg.empty_ua_sensitive_only !== false) {
      matched = '(empty user-agent on sensitive endpoint)';
    } else {
      matched = patterns.find((p) => ua.includes(String(p).toLowerCase())) || null;
    }
    if (matched) {
      hits.push({
        ruleKey: 'suspicious_user_agent', category: byKey.suspicious_user_agent.category,
        label: 'Suspicious user-agent',
        matched, field: 'user-agent',
        evidence: `User-Agent "${truncate(normalized.headers['user-agent'] || '', 120)}" matched indicator "${matched}".`,
        score: byKey.suspicious_user_agent.base_score,
      });
    }
  }

  // 8. Request Rate Anomaly
  if (byKey.rate_anomaly && behavior) {
    const cfg = byKey.rate_anomaly.config || {};
    const maxReq = cfg.max_requests || 120;
    const windowS = cfg.window_seconds || 60;
    const count = behavior.requestCount(sourceIp, windowS);
    if (count > maxReq) {
      hits.push({
        ruleKey: 'rate_anomaly', category: byKey.rate_anomaly.category,
        label: 'Request rate anomaly',
        matched: `${count} requests`,
        field: 'behaviour',
        evidence: `${count} requests from ${sourceIp} within ${windowS}s exceeds threshold of ${maxReq}.`,
        score: byKey.rate_anomaly.base_score,
      });
    }
  }

  // 9. Suspicious HTTP Method
  if (byKey.suspicious_method) {
    const cfg = byKey.suspicious_method.config || {};
    const methods = (cfg.methods || []).map((m) => String(m).toUpperCase());
    if (methods.includes(method)) {
      hits.push({
        ruleKey: 'suspicious_method', category: byKey.suspicious_method.category,
        label: 'Suspicious HTTP method',
        matched: method, field: 'method',
        evidence: `Unusual HTTP method ${method} used for ${path}.`,
        score: byKey.suspicious_method.base_score,
      });
    }
  }

  return hits;
}

function truncate(s, n) {
  const str = String(s || '');
  return str.length > n ? str.slice(0, n) + '…' : str;
}

module.exports = { runDetection, SENSITIVE_PATH_HINTS, REFERER_SENSITIVE };
