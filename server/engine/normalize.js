/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Request normalization: produces a stable, lower-cased, repeatedly
 * URL-decoded view of a request for inspection. Captured content is never
 * executed or evaluated — operators are used only for matching.
 */
'use strict';

/** Repeatedly URL-decode until stable (max 3 passes), tolerating bad input. */
function deepDecode(str) {
  let current = String(str == null ? '' : str);
  for (let i = 0; i < 3; i++) {
    try {
      const decoded = decodeURIComponent(current.replace(/\+/g, ' '));
      if (decoded === current) break;
      current = decoded;
    } catch {
      break;
    }
  }
  return current;
}

/** Collapse whitespace runs and trim, for stable matching. */
function collapse(str) {
  return String(str).replace(/\s+/g, ' ').trim();
}

/**
 * Build a normalized inspection view of a request.
 * @param {{method:string, path:string, query:object, body:any, headers:object}} reqLike
 */
function normalizeRequest(reqLike) {
  const method = String(reqLike.method || '').toUpperCase();
  const rawPath = String(reqLike.path || '/');
  const pathDecoded = deepDecode(rawPath);

  const query = reqLike.query && typeof reqLike.query === 'object' ? reqLike.query : {};
  const body = reqLike.body;
  const headers = reqLike.headers && typeof reqLike.headers === 'object' ? reqLike.headers : {};

  const haystacks = {
    path: collapse(pathDecoded.toLowerCase()),
    query: collapse(deepDecode(flattenValues(query)).toLowerCase()),
    body: collapse(deepDecode(typeof body === 'string' ? body : JSON.stringify(body || '')).toLowerCase()),
    userAgent: String(headers['user-agent'] || '').toLowerCase(),
  };

  return {
    method,
    path: pathDecoded,
    queryString: safeQueryString(reqLike.originalUrl || rawPath),
    query, body, headers,
    haystacks,
    combined: [haystacks.path, haystacks.query, haystacks.body].join(' '),
  };
}

function flattenValues(obj) {
  const parts = [];
  const walk = (v) => {
    if (v == null) return;
    if (Array.isArray(v)) v.forEach(walk);
    else if (typeof v === 'object') Object.values(v).forEach(walk);
    else parts.push(String(v));
  };
  walk(obj);
  return parts.join(' ');
}

function safeQueryString(url) {
  const s = String(url || '');
  const q = s.indexOf('?');
  return q >= 0 ? s.slice(q + 1) : '';
}

/** Short, escaped-safe evidence excerpt (code-side trimming only; rendering escapes). */
function excerpt(text, needle, radius = 40) {
  const idx = text.indexOf(needle);
  if (idx < 0) return text.slice(0, 80);
  const start = Math.max(0, idx - radius);
  const end = Math.min(text.length, idx + needle.length + radius);
  return (start > 0 ? '…' : '') + text.slice(start, end) + (end < text.length ? '…' : '');
}

module.exports = { normalizeRequest, deepDecode, excerpt };
