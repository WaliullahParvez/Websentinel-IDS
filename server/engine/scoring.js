/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Threat scoring: combines rule hits into a 0–100 score and maps it to a
 * severity band. Repeated behaviour from the same source escalates score.
 */
'use strict';

function severityFor(score) {
  if (score >= 70) return 'Critical';
  if (score >= 40) return 'High';
  if (score >= 20) return 'Medium';
  return 'Low';
}

/**
 * @param {Array} hits  detection hits (each with .score)
 * @param {object} opts { repeatCount } — prior suspicious events this hour from same IP
 */
function scoreHits(hits, opts = {}) {
  if (!hits.length) return { score: 0, severity: 'Low', primary: null };
  let score = 0;
  for (const h of hits) score += h.score;
  // Repeat behaviour escalation: +5 per prior event in the hour, capped at +20.
  const repeats = Math.min(opts.repeatCount || 0, 8);
  score += repeats * 5;
  if (score > 100) score = 100;
  // Primary hit = highest individual score
  const primary = [...hits].sort((a, b) => b.score - a.score)[0];
  return { score, severity: severityFor(score), primary };
}

module.exports = { severityFor, scoreHits };
