/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Default detection-rule definitions. Seeded into detection_rules on first
 * run; administrators can enable/disable rules and adjust numeric settings
 * from the dashboard (Settings → Detection Rules).
 */
'use strict';

const DEFAULT_RULES = [
  {
    rule_key: 'sqli',
    name: 'SQL Injection',
    category: 'SQL Injection',
    description: 'Detects SQL metacharacters, comment sequences, UNION/SELECT constructs and stacked queries in request parameters.',
    base_score: 45,
    config: {
      patterns: [
        "' or '1'='1", "' or 1=1", '" or "1"="1', ' or 1=1--', "'--", "' /*",
        'union select', 'union all select', 'information_schema', 'sleep(', 'benchmark(',
        "'; drop ", '"; drop ', ' or 1=1', "' or ", 'xor ', '1=1--', '1=1#',
        'extractvalue(', 'updatexml(', 'load_file(', 'into outfile', 'into dumpfile',
      ],
      max_score: 95,
    },
  },
  {
    rule_key: 'xss',
    name: 'Cross-Site Scripting (XSS)',
    category: 'Cross-Site Scripting',
    description: 'Detects script tags, event-handler attributes, javascript: URIs and common DOM injection vectors.',
    base_score: 40,
    config: {
      patterns: [
        '<script', '</script', '<iframe', '<svg', '<img src=x', 'onerror=', 'onclick=',
        'onload=', 'javascript:', 'vbscript:', 'data:text/html', '<body onload',
        'document.cookie', 'document.write', 'alert(', 'prompt(', 'confirm(',
        '<math', 'xss', 'onmouseover=', 'onfocus=', 'autofocus',
      ],
    },
  },
  {
    rule_key: 'path_traversal',
    name: 'Path Traversal',
    category: 'Path Traversal',
    description: 'Detects directory-traversal sequences and sensitive-file access attempts in paths and parameters.',
    base_score: 45,
    config: {
      patterns: [
        '../', '..\\', '..%2f', '..%5c', '%2e%2e%2f', '%2e%2e/', '....//', '....\\\\',
        '/etc/passwd', '/etc/shadow', 'win.ini', 'boot.ini', '.env', 'wp-config.php',
        '.git/config', '.git/head', 'proc/self', 'php://filter',
      ],
    },
  },
  {
    rule_key: 'command_injection',
    name: 'Command Injection Indicators',
    category: 'Command Injection',
    description: 'Detects shell metacharacters and command-chaining indicators that suggest attempted OS command execution.',
    base_score: 50,
    config: {
      patterns: [
        '; cat ', '; ls ', '; id', '; whoami', '; uname', '| cat ', '| ls ', '&& cat ',
        '&& id', '&& whoami', '$(cat', '`cat', '`id`', '`whoami`', '/bin/sh', '/bin/bash',
        'powershell', 'cmd.exe', '; wget ', '; curl ', '| wget', '| nc ', 'nc -e',
        '%3b%20cat', '%7c%20cat',
      ],
    },
  },
  {
    rule_key: 'brute_force',
    name: 'Brute-Force Login',
    category: 'Brute-Force Login',
    description: 'Flags repeated failed authentication attempts from one source within a short window.',
    base_score: 35,
    config: { max_failures: 5, window_seconds: 300 },
  },
  {
    rule_key: 'directory_enumeration',
    name: 'Directory Enumeration',
    category: 'Directory Enumeration',
    description: 'Flags high volumes of requests for non-existent paths from one source, typical of content discovery.',
    base_score: 30,
    config: { max_distinct_404: 12, window_seconds: 60 },
  },
  {
    rule_key: 'suspicious_user_agent',
    name: 'Suspicious User-Agent',
    category: 'Suspicious User-Agent',
    description: 'Flags scanner tooling, empty/absent agents on sensitive endpoints, and agents containing injection markers.',
    base_score: 25,
    config: {
      patterns: [
        'sqlmap', 'nmap', 'masscan', 'nikto', 'dirbuster', 'gobuster', 'hydra',
        'metasploit', 'burp', 'wpscan', 'acunetix', 'nessus', 'openvas', 'zgrab',
        'python-requests', 'go-http-client', 'libwww-perl', 'curl/', 'wget/',
        'scrapy', 'crawler', 'spider', 'bot',
      ],
      empty_ua_sensitive_only: true,
    },
  },
  {
    rule_key: 'rate_anomaly',
    name: 'Request Rate Anomaly',
    category: 'Rate Anomaly',
    description: 'Flags sources whose request rate exceeds the configured threshold within the window.',
    base_score: 30,
    config: { max_requests: 120, window_seconds: 60 },
  },
  {
    rule_key: 'suspicious_method',
    name: 'Suspicious HTTP Method',
    category: 'Suspicious HTTP Method',
    description: 'Flags rarely-used HTTP methods (TRACE, TRACK, CONNECT, PROPFIND, etc.) outside expected API behaviour.',
    base_score: 35,
    config: { methods: ['TRACE', 'TRACK', 'CONNECT', 'PROPFIND', 'PROPPATCH', 'LOCK', 'UNLOCK', 'MKCOL', 'DEBUG'] },
  },
];

module.exports = { DEFAULT_RULES };
