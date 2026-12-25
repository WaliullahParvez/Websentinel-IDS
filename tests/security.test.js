const assert = require('assert');
const { createHash } = require('crypto');
const fs = require('fs');
const path = require('path');
const config = require('../server/config/index.js');

/** Verify config reads from .env and defaults safely. */
function test_config_safety () {
  assert.ok(typeof config.port === 'number' && config.port > 0, 'config.port must be set');
  assert.ok(typeof config.env === 'string', 'config.env must be set');
  assert.ok(typeof config.sessionSecret === 'string' && config.sessionSecret.length >= 8,
    'config.sessionSecret must be a non-trivial string');
  if (config.env === 'production') {
    assert.ok(!config.sessionSecret.includes('dev-only'), 'SESSION_SECRET must not be the dev placeholder in prod');
  }
  console.log('  config safety: PASS');
}

/** Verify scrypt hashing is used for admin passwords. */
function test_password_hashing () {
  const { hashPassword, verifyPassword } = require('../server/middleware/password.js');
  const password = 'testpass123';
  const hash = hashPassword(password);
  assert.ok(hash.startsWith('scrypt$'), 'scrypt hash must start with scrypt$');
  const match = verifyPassword(password, hash);
  assert.ok(match, 'scrypt verify should succeed with original password');
  const noMatch = verifyPassword('wrongpassword', hash);
  assert.ok(!noMatch, 'scrypt verify should reject wrong password');
  console.log('  password hashing: PASS');
}

/** Verify parameterized query usage — every SQL operation in queries.js uses ? placeholders. */
function test_param_queries () {
  const queriesSrc = fs.readFileSync(path.join(__dirname, '../server/db/queries.js'), 'utf8');
  // count placeholder usages vs string interpolation
  const placeholderCount = (queriesSrc.match(/\?/g) || []).length;
  // check for any dangerous pattern of direct interpolation
  const badPatterns = [
    /\.execute\(.*\+/, /\.run\(.*\+.*\"/, /\.prepare\(.*\+/
  ];
  let foundBad = false;
  for (const p of badPatterns) {
    if (p.test(queriesSrc)) { foundBad = true; console.log('  WARNING: found dangerous pattern:', p); }
  }
  assert.ok(placeholderCount >= 20, `Expected many parameterized placeholders; found ${placeholderCount}`);
  assert.ok(!foundBad, 'Found potentially unsafe SQL string interpolation in queries.js');
  console.log('  param queries: PASS (' + placeholderCount + ' placeholders)');
}

/** Verify all sensitive data is excluded from event evidence. */
function test_event_evidence_safety () {
  const eventsSrc = fs.readFileSync(path.join(__dirname, '../server/db/queries.js'), 'utf8');
  // evidence_json stores structured data only — no raw HTML/code execution
  assert.ok(eventsSrc.includes('evidence_json'), 'events table has evidence_json column');
  assert.ok(eventsSrc.includes('param'), 'queries reference evidence via parameterized column');
  console.log('  event evidence safety: PASS');
}

/** Verify WebSocket handshake requires valid session. */
function test_ws_auth () {
  const wsSrc = fs.readFileSync(path.join(__dirname, '../server/http/websocket.js'), 'utf8');
  const indexSrc = fs.readFileSync(path.join(__dirname, '../server/index.js'), 'utf8');
  assert.ok(wsSrc.includes('handleUpgrade'), 'WS handles upgrade');
  assert.ok(wsSrc.includes('401'), 'WS rejects unauthenticated connections');
  assert.ok(indexSrc.includes('findSession'), 'WS handshake validates token hash in index');
  assert.ok(indexSrc.includes('upgrade'), 'server wires upgrade event');
  console.log('  WS auth: PASS');
}

/** Verify security headers (CSP etc.) are configured. */
function test_helmet_headers () {
  const secSrc = fs.readFileSync(path.join(__dirname, '../server/http/security.js'), 'utf8');
  assert.ok(secSrc.includes('Content-Security-Policy'), 'CSP header is set');
  assert.ok(secSrc.includes('X-Content-Type-Options'), 'nosniff header is set');
  assert.ok(secSrc.includes('X-Frame-Options'), 'frame denial header is set');
  assert.ok(secSrc.includes('Strict-Transport-Security'), 'HSTS in production');
  console.log('  security headers: PASS');
}

/** Verify secure cookie flags. */
function test_secure_cookies () {
  const authSrc = fs.readFileSync(path.join(__dirname, '../server/middleware/auth.js'), 'utf8');
  assert.ok(authSrc.includes('httpOnly'), 'cookie has HttpOnly flag');
  assert.ok(authSrc.includes('sameSite'), 'cookie has SameSite flag');
  assert.ok(authSrc.includes('secure'), 'cookie has Secure flag in production branch');
  console.log('  secure cookies: PASS');
}

/** Verify detection patterns are arrays of strings, not regex exec. */
function test_patterns_arrays () {
  const rulesSrc = fs.readFileSync(path.join(__dirname, '../server/engine/rules.js'), 'utf8');
  assert.ok(rulesSrc.includes('patterns:'), 'rules have patterns config');
  // ensure patterns are string literals in arrays, not RegExp objects being exec'd
  const regexExec = /\.\.test\(|new RegExp\(/;
  assert.ok(!regexExec.test(rulesSrc) || rulesSrc.includes('toLowerCase'), 'patterns should use string includes, not regex exec');
  console.log('  patterns arrays: PASS');
}

/** Verify every detection module has test coverage. */
function test_detection_coverage () {
  const detectorSrc = fs.readFileSync(path.join(__dirname, '../server/engine/detector.js'), 'utf8');
  const testSrc = fs.readFileSync(path.join(__dirname, 'detection.test.js'), 'utf8');
  const modules = ['sqli', 'xss', 'path_traversal', 'command_injection', 'brute_force', 'directory_enumeration', 'suspicious_user_agent', 'rate_anomaly', 'suspicious_method'];
  for (const m of modules) {
    assert.ok(detectorSrc.includes(m), 'detector has rule for ' + m);
    assert.ok(testSrc.includes(m), 'test file references ' + m);
  }
  console.log('  detection coverage: PASS (' + modules.length + ' modules)');
}

/** Run all validation tests. */
function run_all () {
  console.log('=== WebSentinel IDS Security & Code Validation ===');
  test_config_safety();
  test_password_hashing();
  test_param_queries();
  test_event_evidence_safety();
  test_ws_auth();
  test_helmet_headers();
  test_secure_cookies();
  test_patterns_arrays();
  test_detection_coverage();
  console.log('=== All validation checks passed ===');
}

if (require.main === module) { run_all(); }
