/*
 * WebSentinel IDS — Web Application Intrusion Detection System
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 * See LICENSE for terms.
 *
 * Shared contextual constants for the detection engine.
 */
'use strict';

// Paths where extra scrutiny applies (used for elevated contextual checks).
const REFERER_SENSITIVE = ['/login', '/admin', '/auth', '/account', '/checkout', '/payment'];

module.exports = { REFERER_SENSITIVE };
