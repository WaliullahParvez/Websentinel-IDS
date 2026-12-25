/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Minimal routing + request-context helpers built on Node's http module,
 * so the application runs with zero external dependencies.
 */
'use strict';

const { URL } = require('url');

function parseCookies(header) {
  const out = {};
  String(header || '').split(';').forEach((part) => {
    const idx = part.indexOf('=');
    if (idx > 0) {
      try { out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim()); }
      catch { out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim(); }
    }
  });
  return out;
}

class Req {
  constructor(rawReq, server) {
    this.raw = rawReq;
    this.method = rawReq.method;
    this.headers = rawReq.headers || {};
    const u = new URL(rawReq.url || '/', 'http://localhost');
    this.path = u.pathname;
    this.originalUrl = rawReq.url;
    this.query = {};
    for (const [k, v] of u.searchParams.entries()) this.query[k] = v;
    this.cookies = parseCookies(this.headers.cookie);
    this.ip = clientIp(rawReq);
    this.server = server || null;
  }
  get(name) { return this.headers[String(name).toLowerCase()]; }
}

class Res {
  constructor(rawRes) {
    this.raw = rawRes;
    this.statusCode = 200;
    this._headers = {};
    this._cookies = [];
  }
  status(code) { this.statusCode = code; return this; }
  set(field, value) { this._headers[field] = value; return this; }
  header(field, value) { this._headers[field] = value; return this; }
  cookie(name, value, opts = {}) {
    let c = `${name}=${encodeURIComponent(value)}`;
    if (opts.maxAge) c += `; Max-Age=${Math.floor(opts.maxAge / 1000)}`;
    c += `; Path=${opts.path || '/'}`;
    if (opts.httpOnly) c += '; HttpOnly';
    if (opts.secure) c += '; Secure';
    if (opts.sameSite) c += `; SameSite=${opts.sameSite.charAt(0).toUpperCase() + opts.sameSite.slice(1)}`;
    this._cookies.push(c);
    return this;
  }
  clearCookie(name, opts = {}) {
    this._cookies.push(`${name}=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=${opts.path || '/'}`);
    return this;
  }
  json(obj) {
    const body = JSON.stringify(obj);
    this.raw.writeHead(this.statusCode, {
      ...this._headers,
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': Buffer.byteLength(body),
      ...(this._cookies.length ? { 'Set-Cookie': this._cookies } : {}),
    });
    this.raw.end(body);
    return this;
  }
  send(body) {
    const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body));
    const ct = this._headers['Content-Type'] || 'text/html; charset=utf-8';
    this.raw.writeHead(this.statusCode, {
      ...this._headers,
      'Content-Type': ct,
      'Content-Length': buf.length,
      ...(this._cookies.length ? { 'Set-Cookie': this._cookies } : {}),
    });
    this.raw.end(buf);
    return this;
  }
  redirect(location) {
    this.raw.writeHead(302, { ...this._headers, Location: location, 'Content-Length': 0 });
    this.raw.end();
    return this;
  }
  get headerSent() { return this.raw.headersSent; }
}

function clientIp(rawReq) {
  if (!rawReq) return 'unknown';
  const addr = rawReq.socket && rawReq.socket.remoteAddress;
  return addr || 'unknown';
}

/** Read and parse a request body with a size cap. Resolves { body, tooLarge }. */
function readBody(rawReq, limitBytes) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    rawReq.on('data', (chunk) => {
      size += chunk.length;
      if (size > limitBytes) { tooLarge = true; return; }
      chunks.push(chunk);
    });
    rawReq.on('end', () => {
      if (tooLarge) return resolve({ tooLarge: true, body: null, raw: '' });
      const text = Buffer.concat(chunks).toString('utf8');
      const ct = (rawReq.headers['content-type'] || '').toLowerCase();
      let body = null;
      if (text) {
        if (ct.includes('application/json')) {
          try { body = JSON.parse(text); }
          catch { return resolve({ malformed: true, body: null, raw: text }); }
        } else if (ct.includes('application/x-www-form-urlencoded')) {
          body = {};
          for (const [k, v] of new URLSearchParams(text).entries()) body[k] = v;
        } else {
          body = text;
        }
      }
      resolve({ body: body === null ? {} : body, raw: text, tooLarge: false });
    });
    rawReq.on('error', () => resolve({ body: {}, raw: '', tooLarge: false }));
  });
}

function parseLimit(limit) {
  const m = String(limit).match(/^(\d+)\s*(kb|mb)?$/i);
  if (!m) return 256 * 1024;
  const n = parseInt(m[1], 10);
  const unit = (m[2] || '').toLowerCase();
  if (unit === 'mb') return n * 1024 * 1024;
  if (unit === 'kb') return n * 1024;
  return n;
}

module.exports = { Req, Res, parseCookies, readBody, parseLimit, clientIp };
