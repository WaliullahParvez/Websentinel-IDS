/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * In-memory behavioural counters used by brute-force, enumeration and
 * rate-anomaly detection. Counters are per-source-IP and time-windowed;
 * they reset on restart (detection state is intentionally ephemeral).
 */
'use strict';

class BehaviorTracker {
  constructor() {
    this.reset();
  }

  reset() {
    this.failedLogins = new Map(); // ip -> timestamps[]
    this.notFoundPaths = new Map(); // ip -> Map<path, ts>
    this.requestTimes = new Map(); // ip -> timestamps[]
  }

  _prune(map, key, windowMs) {
    const now = Date.now();
    const arr = (map.get(key) || []).filter((t) => now - t <= windowMs);
    if (arr.length) map.set(key, arr); else map.delete(key);
    return arr;
  }

  recordRequest(ip) {
    const arr = this.requestTimes.get(ip) || [];
    arr.push(Date.now());
    this.requestTimes.set(ip, arr);
  }

  requestCount(ip, windowSeconds) {
    return this._prune(this.requestTimes, ip, windowSeconds * 1000).length;
  }

  recordFailedLogin(ip) {
    const arr = this.failedLogins.get(ip) || [];
    arr.push(Date.now());
    this.failedLogins.set(ip, arr);
  }

  failedLoginCount(ip, windowSeconds) {
    return this._prune(this.failedLogins, ip, windowSeconds * 1000).length;
  }

  recordNotFound(ip, path) {
    let paths = this.notFoundPaths.get(ip);
    if (!paths) { paths = new Map(); this.notFoundPaths.set(ip, paths); }
    paths.set(path, Date.now());
  }

  distinctNotFoundCount(ip, windowSeconds) {
    const paths = this.notFoundPaths.get(ip);
    if (!paths) return 0;
    const cutoff = Date.now() - windowSeconds * 1000;
    let count = 0;
    for (const [p, ts] of paths) {
      if (ts >= cutoff) count++;
      else paths.delete(p);
    }
    if (!paths.size) this.notFoundPaths.delete(ip);
    return count;
  }
}

module.exports = { BehaviorTracker };
