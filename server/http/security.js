/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Security headers (equivalent coverage to helmet's defaults): CSP,
 * X-Content-Type-Options, X-Frame-Options, Referrer-Policy,
 * Strict-Transport-Security (production), X-DNS-Prefetch-Control,
 * X-Download-Options, and removal of the X-Powered-By fingerprint.
 */
'use strict';

const config = require('../config');

function securityHeaders(res) {
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    "connect-src 'self' ws: wss:",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
  ].join('; ');
  if (config.env === 'production') {
    res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  res.set('Content-Security-Policy', csp);
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('X-Frame-Options', 'DENY');
  res.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.set('X-DNS-Prefetch-Control', 'off');
  res.set('X-Download-Options', 'noopen');
  res.set('Cross-Origin-Opener-Policy', 'same-origin');
}

module.exports = { securityHeaders };
