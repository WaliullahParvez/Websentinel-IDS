# WebSentinel IDS

### Web Application Intrusion Detection System

Copyright © 2026 Muhammad Parvez Ahmed. All Rights Reserved.

WebSentinel IDS is a monitoring gateway for web applications. It inspects
incoming HTTP requests, identifies suspicious activity, assigns threat
scores, and records explainable security events for review by an
administrator. It detects and logs; it does not block traffic in this
release.

Built with Node.js (built-in HTTP server, no framework dependency),
SQLite via Node's `node:sqlite`, and vanilla HTML/CSS/JavaScript.
Real-time events are delivered over an authenticated WebSocket feed.

---

## Features

**Detection (9 modules)**

1. SQL injection indicators in query, body, and path
2. Cross-site scripting indicators
3. Path traversal
4. Command injection indicators
5. Brute-force login behaviour (repeated failed authentication)
6. Directory enumeration (distinct 404 paths per source)
7. Suspicious user-agents (scanner tooling, empty agent on sensitive endpoints)
8. Request-rate anomalies per source
9. Suspicious HTTP methods (TRACE, CONNECT, PROPFIND, …)

Requests are normalized (repeated URL-decoding, whitespace collapse) before
inspection. Multiple indicators can fire on one request; evidence is
recorded verbatim (truncated) and never executed.

**Threat scoring** — 0–100. 0–19 Low · 20–39 Medium · 40–69 High ·
70–100 Critical. Repeated suspicious behaviour from one source within an
hour escalates the score. Suspicious activity is labelled as an
*indicator*, never as a confirmed successful attack.

**Dashboard (SOC interface, IBM Plex Sans + JetBrains Mono)**

- Overview: request totals, flagged requests, incidents, critical alerts,
  activity chart (last 24h), category distribution, recent activity
- Live Monitoring: real-time WebSocket feed of detections
- Security Events: searchable/filterable table (category, severity, IP,
  status, date); click an event for full details and evidence; update status
- Detection Rules: enable/disable rules, adjust base scores and patterns
- IP Lists: allow/deny reference lists with notes (allowlisted sources are
  excluded from detection; denial is recorded only — nothing is blocked)
- Settings: system information and administrator audit log

**Security**

- scrypt password hashing (Node built-in), constant-time verification
- Opaque session tokens stored hashed (SHA-256) in SQLite; `HttpOnly`,
  `SameSite=Lax`, `Secure` in production; 8-hour expiry
- Login lockout: 5 failures → 15-minute lockout per source IP
- CSRF protection (double-submit token) on all mutating API calls
- Security headers: strict CSP, `nosniff`, `DENY` framing, referrer policy,
  HSTS in production
- Parameterized SQL throughout; request body size limits; safe error handling
  (no stack traces to clients)
- WebSocket feed requires a valid session; unauthenticated upgrades rejected
- Administrator actions written to an audit log
- Captured attacker-controlled data is stored as inert text and escaped on
  render; it is never executed or evaluated

---

## Quick start

Requires **Node.js 22+** (for the built-in `node:sqlite` module). No
`npm install` step is needed — the application has zero runtime
dependencies.

```bash
# 1. Configure (optional — sensible defaults exist for local development)
cp .env.example .env
#    edit .env: set SESSION_SECRET and ADMIN_PASSWORD

# 2. Initialize the database (creates schema, default rules, bootstrap admin)
npm run init-db

# 3. Start
npm start
```

Open <http://localhost:3000>, sign in with the bootstrap administrator
(default username `admin`; password from `ADMIN_PASSWORD`, or
`ChangeMe!12345` if unset — **change it immediately**), and use
`/demo/ping?q=…` to send test traffic at the detector.

To add an administrator:

```bash
npm run create-admin -- alice 'A-Strong-Password-123'
```

### Verify detection works

```bash
curl 'http://localhost:3000/demo/ping?q=%27%20OR%20%271%27%3D%271'   # SQL injection indicator
curl 'http://localhost:3000/demo/ping?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E'  # XSS indicator
curl -X TRACE 'http://localhost:3000/demo/ping'                      # suspicious method
```

Events appear in the dashboard immediately (Live Monitoring + Security
Events) and anomalous search/404/source behaviour is tracked per IP.

---

## Tests

```bash
npm test
```

Runs the detection test-suite (all nine modules, benign/false-positive
cases, scoring, normalization) and the security validation suite
(config safety, password hashing, parameterized queries, cookie flags,
security headers, WebSocket auth, detection coverage).

---

## Project structure

```
server/
  index.js               entry point: HTTP server, dispatch, monitoring hook
  config/index.js        environment configuration (.env loader included)
  db/                    SQLite schema + parameterized data-access layer
  engine/                normalization, behavior tracking, detection, scoring
  http/                  request/response helpers, security headers, WebSocket
  middleware/            session auth, CSRF tokens, password hashing
  routes/                auth handlers, dashboard API handlers
  services/              event recording + live broadcast
public/                  dashboard (login.html, index.html, css/, js/)
tests/                   detection + security test suites
scripts/                 init-db, create-admin
data/                    SQLite database (created at runtime)
```

The detection engine is deliberately dependency-free so the rules can be
audited and tuned quickly. Administrator changes to rules (enable/disable,
base score, patterns) persist in SQLite and take effect on the next request.

---

## Detection scope and limitations

WebSentinel is an indicator-based detector, not a proof of compromise:

- Pattern checks use normalized string matching, not full parsing.
  Encoded/obfuscated payloads that survive normalization may evade a rule.
- Behavioural detectors rely on in-memory counters; restarting the process
  resets brute-force/enumeration/rate windows.
- Legitimate-but-unusual traffic (API clients with scanner-like
  user-agents, health checks using odd methods) can generate events —
  use the IP allowlist for trusted automation, and review flagged events
  rather than treating them as confirmed attacks.
- This release detects and logs only. Blocking/enforcement, TLS
  termination, and multi-node collection are out of scope.

Test against applications and environments you own or have permission to
assess.

---

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3000` | Listen port |
| `NODE_ENV` | `development` | `production` enables `Secure` cookies + HSTS |
| `SESSION_SECRET` | dev placeholder | Set a long random value in production |
| `SESSION_MAX_AGE_MS` | `28800000` (8h) | Session lifetime |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / `ChangeMe!12345` | Bootstrap admin (first run only) |
| `EVENT_SCORE_THRESHOLD` | `20` | Minimum score recorded as a security event |
| `BODY_LIMIT` | `256kb` | Maximum request body size |
| `DB_PATH` | `data/websentinel.db` | SQLite file location |
| `TRUST_PROXY` | `false` | Honor `X-Forwarded-For` (only behind a trusted proxy) |

Secrets belong in environment variables; never commit `.env`.

---

## License

MIT — see `LICENSE`. Copyright © 2026 Muhammad Parvez Ahmed.
Third-party assets (fonts) remain under their respective licenses.
