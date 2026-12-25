const assert = require('assert');
const { normalizeRequest } = require('../server/engine/normalize.js');
const { runDetection } = require('../server/engine/detector.js');
const { DEFAULT_RULES } = require('../server/engine/rules.js');
const { BehaviorTracker } = require('../server/engine/behavior.js');
const { scoreHits, severityFor } = require('../server/engine/scoring.js');

/** Helper to enable all default rules for test */
function enableAll(rules) {
  return rules.map(r => ({ ...r, enabled: true }));
}

const rules = enableAll(DEFAULT_RULES);

function baseReq(overrides = {}) {
  return {
    method: 'GET',
    path: '/api/test',
    originalUrl: '/api/test',
    query: {},
    body: {},
    headers: { 'user-agent': 'Mozilla/5.0' },
    ...overrides,
  };
}

/** Run detection and return hits */
function detect(req, behavior, ip, outcome = {}) {
  const b = behavior || new BehaviorTracker();
  const normalized = normalizeRequest(req);
  return runDetection(normalized, rules, b, ip || '1.2.3.4', outcome);
}

/* --- SQL Injection --- */
function test_sqli() {
  const hits = detect(baseReq({ query: { q: "' OR '1'='1" } }));
  assert.ok(hits.some(h => h.ruleKey === 'sqli'), 'SQL injection rule should fire');
  console.log('  sqli detection: PASS');
}

/* --- XSS --- */
function test_xss() {
  const hits = detect(baseReq({ body: { comment: '<script>alert(1)</script>' } }));
  assert.ok(hits.some(h => h.ruleKey === 'xss'), 'XSS rule should fire');
  console.log('  xss: PASS');
}

/* --- Path Traversal --- */
function test_path_traversal() {
  const hits = detect(baseReq({ path: '/files/../../../etc/passwd' }));
  assert.ok(hits.some(h => h.ruleKey === 'path_traversal'), 'Path traversal rule should fire');
  console.log('  path_traversal: PASS');
}

/* --- Command Injection --- */
function test_command_injection() {
  const hits = detect(baseReq({ query: { cmd: '; cat /etc/passwd' } }));
  assert.ok(hits.some(h => h.ruleKey === 'command_injection'), 'Command injection rule should fire');
  console.log('  command_injection: PASS');
}

/* --- Brute-Force Login --- */
function test_brute_force() {
  const behavior = new BehaviorTracker();
  for (let i = 0; i < 6; i++) behavior.recordFailedLogin('1.2.3.4');
  const hits = detect(baseReq({ method: 'POST', path: '/login', body: {} }), behavior, '1.2.3.4', { failedAuth: true });
  assert.ok(hits.some(h => h.ruleKey === 'brute_force'), 'Brute-force rule should fire');
  console.log('  brute_force: PASS');
}

/* --- Directory Enumeration --- */
function test_directory_enumeration() {
  const behavior = new BehaviorTracker();
  for (let i = 0; i < 15; i++) behavior.recordNotFound('1.2.3.4', '/path' + i);
  const hits = detect(baseReq({ path: '/nonexistent' }), behavior, '1.2.3.4', { statusCode: 404 });
  assert.ok(hits.some(h => h.ruleKey === 'directory_enumeration'), 'Directory enumeration rule should fire');
  console.log('  directory_enumeration: PASS');
}

/* --- Suspicious User-Agent --- */
function test_suspicious_user_agent() {
  const hits = detect(baseReq({ headers: { 'user-agent': 'sqlmap/1.5' } }));
  assert.ok(hits.some(h => h.ruleKey === 'suspicious_user_agent'), 'Suspicious UA rule should fire');
  console.log('  suspicious_user_agent: PASS');
}

/* --- Rate Anomaly --- */
function test_rate_anomaly() {
  const behavior = new BehaviorTracker();
  for (let i = 0; i < 130; i++) behavior.recordRequest('1.2.3.4');
  const hits = detect(baseReq(), behavior, '1.2.3.4', {});
  assert.ok(hits.some(h => h.ruleKey === 'rate_anomaly'), 'Rate anomaly rule should fire');
  console.log('  rate_anomaly: PASS');
}

/* --- Suspicious HTTP Method --- */
function test_suspicious_method() {
  const hits = detect(baseReq({ method: 'TRACE' }));
  assert.ok(hits.some(h => h.ruleKey === 'suspicious_method'), 'Suspicious method rule should fire');
  console.log('  suspicious_method: PASS');
}

/* --- Benign request (false positive check) --- */
function test_benign() {
  const hits = detect(baseReq());
  assert.equal(hits.length, 0, 'No detection hits for benign request');
  console.log('  benign request: PASS');
}

/* --- Benign with artifacts that resemble attacks but are normal --- */
function test_benign_normal_patterns() {
  const cases = [
    baseReq({ path: '/api/users/123/profile', query: { limit: '20' } }),
    baseReq({ body: { name: 'John Doe', email: 'john@example.com' } }),
    baseReq({ query: { q: 'how to use the & symbol' } }),       // & is common in search text
    baseReq({ path: '/static/js/app.js' }),                      // normal JS file path (not monitored in prod middleware, but engine sees it)
  ];
  for (let i = 0; i < cases.length; i++) {
    const hits = detect(cases[i], new BehaviorTracker(), '9.9.9.9');
    assert.equal(hits.length, 0, `Benign case ${i} should have no hits: ${JSON.stringify(hits)}`);
  }
  console.log('  benign normal patterns (false-positive check): PASS');
}

/* --- Scoring --- */
function test_scoring() {
  assert.equal(severityFor(10), 'Low');
  assert.equal(severityFor(30), 'Medium');
  assert.equal(severityFor(55), 'High');
  assert.equal(severityFor(85), 'Critical');
  assert.equal(severityFor(0), 'Low');
  assert.equal(severityFor(19), 'Low');
  assert.equal(severityFor(20), 'Medium');
  assert.equal(severityFor(40), 'High');
  assert.equal(severityFor(70), 'Critical');

  const { score } = scoreHits([{ score: 30 }, { score: 20 }], { repeatCount: 0 });
  assert.equal(score, 50, 'Combined score sums hits');
  const { score: score2 } = scoreHits([{ score: 90 }], { repeatCount: 8 });
  assert.equal(score2, 100, 'Score capped at 100');

  console.log('  scoring: PASS');
}

/* --- Normalization (double encoding) --- */
function test_normalization() {
  const { deepDecode } = require('../server/engine/normalize.js');
  assert.equal(deepDecode('%2527%2520OR%2520%25271%2527%253D%25271'), "' OR '1'='1");
  assert.equal(deepDecode('hello+world'), 'hello world');
  assert.equal(deepDecode('no-encoding'), 'no-encoding');
  console.log('  normalization: PASS');
}

/** Run all detection tests. */
function run_all() {
  console.log('=== WebSentinel IDS Detection Tests ===');
  test_sqli();
  test_xss();
  test_path_traversal();
  test_command_injection();
  test_brute_force();
  test_directory_enumeration();
  test_suspicious_user_agent();
  test_rate_anomaly();
  test_suspicious_method();
  test_benign();
  test_benign_normal_patterns();
  test_scoring();
  test_normalization();
  console.log('=== All detection tests passed ===');
}

if (require.main === module) { run_all(); }

module.exports = { test_sqli, test_xss };
