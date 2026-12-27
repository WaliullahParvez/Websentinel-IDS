/*
 * WebSentinel IDS — Dashboard application logic
 * Copyright (c) 2026 Muhammad Parvez Ahmed. All Rights Reserved.
 */
(function () {
  'use strict';

  /* ---------- small utils ---------- */
  function $ (sel, ctx) { return (ctx || document).querySelector(sel); }
  function $$ (sel, ctx) { return Array.from((ctx || document).querySelectorAll(sel)); }
  function esc (str) { return String(str || '').replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[s])); }
  function fmtTime (iso) { try { return new Date(iso).toLocaleString(undefined, {hour12:false}); } catch { return iso; } }
  function fmtDate (iso) { try { return new Date(iso).toLocaleDateString(); } catch { return iso; } }
  function badgeCls (sev) {
    return sev === 'Critical' ? 'badge-critical' :
           sev === 'High'     ? 'badge-high' :
           sev === 'Medium'   ? 'badge-medium' : 'badge-low';
  }
  function statusBadgeCls (s) {
    return s === 'resolved' ? 'badge-resolved' :
           s === 'ignored'  ? 'badge-ignored' :
           s === 'open'     ? 'badge-open' : '';
  }

  /* ---------- state ---------- */
  var state = {
    csrfToken: '',
    views: ['overview','live','events','rules','ips','settings'],
    currentView: 'overview',
    ws: null,
    eventsPage: 1,
    eventsTotal: 0,
    eventLimit: 50,
    filters: { category:'', severity:'', ip:'', status:'', date:'' },
    categoryOptions: [],
  };

  /* ---------- toast ---------- */
  function toast (msg, isError) {
    var wrap = $('#toast-wrap');
    var el = document.createElement('div');
    el.className = 'toast' + (isError ? ' error' : '');
    el.textContent = msg;
    wrap.appendChild(el);
    setTimeout(function () { el.remove(); }, isError ? 6000 : 3000);
  }

  /* ---------- API ---------- */
  async function api (path, opts) {
    var h = { 'Content-Type': 'application/json' };
    if (state.csrfToken) h['X-CSRF-Token'] = state.csrfToken;
    var res = await fetch('/api' + path, Object.assign({ credentials: 'same-origin', headers: h }, opts || {}));
    var ct = res.headers.get('content-type') || '';
    var data = ct.includes('application/json') ? await res.json().catch(function(){return null;}) : null;
    if (!res.ok) {
      var msg = (data && data.error) || ('HTTP ' + res.status);
      throw new Error(msg);
    }
    return data;
  }

  async function loadCsrf () {
    try {
      var d = await api('/auth/csrf-token');
      state.csrfToken = d.csrfToken;
    } catch { /* ignore */ }
  }

  async function getMe () {
    try {
      var d = await api('/auth/me');
      $('#user-info').innerHTML = 'Signed in as <strong>' + esc(d.username) + '</strong> (' + esc(d.role) + ')';
    } catch { /* not authenticated handled by server */ }
  }

  async function logout () {
    try { await api('/auth/logout', { method: 'POST' }); }
    catch {}
    window.location.href = '/login';
  }

  /* ---------- views ---------- */
  function showView (name) {
    state.currentView = name;
    $$('.view').forEach(function (v) { v.classList.toggle('active', v.id === 'view-' + name); });
    $$('.nav a').forEach(function (a) { a.classList.toggle('active', a.dataset.view === name); });
    $('#page-title').textContent = name.charAt(0).toUpperCase() + name.slice(1).replace(/([A-Z])/g, ' $1');
    if (name === 'overview') loadOverview();
    else if (name === 'live') { /* live feed self-initializes */ }
    else if (name === 'events') { state.eventsPage = 1; loadEvents(); loadEventFilters(); }
    else if (name === 'rules') loadRules();
    else if (name === 'ips') loadIps();
    else if (name === 'settings') loadSettings();
  }

  /* ---------- WebSocket ---------- */
  function connectWs () {
    if (state.ws) return;
    var proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    var ws = new WebSocket(proto + '//' + location.host + '/ws');
    ws.onopen = function () {
      setWsStatus(true);
    };
    ws.onclose = function () {
      state.ws = null;
      setWsStatus(false);
      setTimeout(connectWs, 3000);
    };
    ws.onerror = function () { /* onclose fires */ };
    ws.onmessage = function (evt) {
      try {
        var msg = JSON.parse(evt.data);
        if (msg.type === 'hello') {
          /* connected */
        } else if (msg.type === 'event') {
          onLiveEvent(msg.event);
          refreshOverviewStats();
        } else if (msg.type === 'stats') {
          refreshOverviewStats();
        }
      } catch {}
    };
    state.ws = ws;
  }

  function setWsStatus (connected) {
    var pill = $('#ws-status');
    var pill2 = $('#live-pill');
    pill.classList.toggle('off', !connected);
    pill.innerHTML = '<span class="pulse"></span>' + (connected ? 'Connected' : 'Disconnected');
    pill2.classList.toggle('off', !connected);
    pill2.innerHTML = '<span class="pulse"></span>' + (connected ? 'Live' : 'Offline');
  }

  /* ---------- overview ---------- */
  async function loadOverview () {
    var d = await api('/stats/overview');
    if (!d) return;
    renderOverview(d);
    renderActivityChart(d.hourly || []);
  }

  async function refreshOverviewStats () {
    var d = await api('/stats/overview');
    if (d) renderOverview(d);
  }

  function renderOverview (d) {
    $('#stat-total').textContent = d.totalRequests;
    $('#stat-flagged').textContent = d.suspiciousRequests;
    $('#stat-incidents').textContent = d.incidents;
    $('#stat-critical').textContent = d.criticalAlerts;

    // category bars
    var cats = d.byCategory || [];
    var wrap = $('#category-bars');
    if (!cats.length) {
      wrap.innerHTML = '<div class="empty">No events recorded yet</div>';
      return;
    }
    var max = Math.max.apply(Math, cats.map(function(c){return c.c;}));
    wrap.innerHTML = cats.map(function(c){
      var pct = (c.c / max) * 100;
      return '<div class="bar-row"><span class="cat">' + esc(c.category) + '</span>' +
        '<div class="track"><i style="width:' + pct + '%; background:var(--accent-dim)"></i></div>' +
        '<span class="n">' + c.c + '</span></div>';
    }).join('');

    // recent events
    var recent = d.recent || [];
    var tbody = $('#recent-events');
    if (!recent.length) {
      tbody.innerHTML = '<div class="empty">No events recorded yet</div>';
      return;
    }
    tbody.innerHTML = '<table class="responsive"><thead><tr><th>Time</th><th>UID</th><th>Category</th><th>Severity</th><th>Source IP</th></tr></thead><tbody>' +
      recent.map(function(e){
        return '<tr class="clickable" data-id="' + e.id + '">' +
          '<td>' + fmtTime(e.created_at) + '</td>' +
          '<td class="mono">' + esc(e.event_uid) + '</td>' +
          '<td>' + esc(e.category) + '</td>' +
          '<td><span class="badge ' + badgeCls(e.severity) + '">' + esc(e.severity) + '</span></td>' +
          '<td class="mono">' + esc(e.source_ip) + '</td>' +
        '</tr>';
      }).join('') + '</tbody></table>';
    $$('#recent-events tbody tr').forEach(function(tr){
      tr.addEventListener('click', function(){ openEventDrawer(parseInt(tr.dataset.id, 10)); });
    });
  }

  /* ---------- activity chart (dependency-free canvas renderer) ---------- */
  function renderActivityChart (hourly) {
    var canvas = $('#activity-chart');
    if (!canvas) return;
    var dpr = window.devicePixelRatio || 1;
    var rect = canvas.getBoundingClientRect();
    var W = Math.max(rect.width || 600, 320);
    var H = 220;
    canvas.width = W * dpr;
    canvas.height = H * dpr;
    canvas.style.width = W + 'px';
    canvas.style.height = H + 'px';
    var ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    var padL = 34, padR = 10, padT = 14, padB = 26;
    var plotW = W - padL - padR, plotH = H - padT - padB;

    var total = hourly.map(function(h){ return h.total; });
    var flagged = hourly.map(function(h){ return h.flagged || 0; });
    var max = Math.max.apply(Math, total.concat([1]));
    max = Math.ceil(max * 1.15);

    // grid + y axis
    ctx.font = '10px "JetBrains Mono", monospace';
    ctx.textAlign = 'right';
    var ticks = 4;
    for (var i = 0; i <= ticks; i++) {
      var y = padT + plotH - (i / ticks) * plotH;
      var val = Math.round((i / ticks) * max);
      ctx.strokeStyle = '#1e2735';
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + plotW, y); ctx.stroke();
      ctx.fillStyle = '#5f6d82';
      ctx.fillText(String(val), padL - 6, y + 3);
    }

    function line(values, color, width, pointRadius) {
      if (values.length < 2) return;
      ctx.strokeStyle = color;
      ctx.lineWidth = width;
      ctx.beginPath();
      values.forEach(function(v, idx) {
        var x = padL + (values.length === 1 ? plotW / 2 : (idx / (values.length - 1)) * plotW);
        var y = padT + plotH - (v / max) * plotH;
        if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      });
      ctx.stroke();
      if (pointRadius > 0) {
        ctx.fillStyle = color;
        values.forEach(function(v, idx) {
          var x = padL + (idx / Math.max(values.length - 1, 1)) * plotW;
          var y = padT + plotH - (v / max) * plotH;
          ctx.beginPath(); ctx.arc(x, y, pointRadius, 0, Math.PI * 2); ctx.fill();
        });
      }
    }

    if (hourly.length < 2) {
      ctx.fillStyle = '#5f6d82';
      ctx.textAlign = 'center';
      ctx.font = '12px "IBM Plex Sans", sans-serif';
      ctx.fillText(hourly.length === 0 ? 'No request activity in the last 24 hours' : 'Collecting data…', padL + plotW / 2, padT + plotH / 2);
      // legend
      ctx.textAlign = 'left';
      return;
    }

    line(total, '#5f6d82', 1.5, 0);
    line(flagged, '#3fb27f', 2, 3);

    // x labels (sparse)
    ctx.fillStyle = '#5f6d82';
    ctx.font = '10px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    var step = Math.max(1, Math.ceil(hourly.length / 8));
    hourly.forEach(function(h, idx) {
      if (idx % step !== 0) return;
      var x = padL + (idx / (hourly.length - 1)) * plotW;
      ctx.fillText(h.hour.slice(11, 16), x, H - 8);
    });

    // legend
    ctx.textAlign = 'left';
    ctx.font = '11px "IBM Plex Sans", sans-serif';
    ctx.fillStyle = '#5f6d82';
    ctx.fillRect(padL + 4, 2, 14, 3);
    ctx.fillText('Total', padL + 22, 10);
    ctx.fillStyle = '#3fb27f';
    ctx.fillRect(padL + 66, 2, 14, 3);
    ctx.fillText('Flagged', padL + 84, 10);
  }

  /* ---------- live feed ---------- */
  function onLiveEvent (e) {
    var feed = $('#live-feed');
    if (feed.querySelector('.empty')) feed.innerHTML = '';
    var item = document.createElement('div');
    item.className = 'feed-item new';
    var dotColor = e.severity === 'Critical' ? 'var(--crit)' : e.severity === 'High' ? 'var(--high)' : e.severity === 'Medium' ? 'var(--warn)' : 'var(--low)';
    item.innerHTML = '<div class="sev-dot" style="background:' + dotColor + '"></div>' +
      '<div style="flex:1; min-width:0;">' +
        '<div style="display:flex; align-items:center; gap:8px; margin-bottom:2px;">' +
          '<span class="badge ' + badgeCls(e.severity) + '">' + esc(e.severity) + '</span>' +
          '<span class="mono" style="color:var(--text-dim)">' + esc(e.event_uid) + '</span>' +
          '<span style="color:var(--text-faint); font-size:11px;">' + esc(e.category) + '</span>' +
        '</div>' +
        '<div class="feed-meta">' + esc(e.method) + ' ' + esc(e.endpoint) + ' · ' + esc(e.source_ip) + ' · ' + fmtTime(e.created_at) + '</div>' +
      '</div>';
    feed.prepend(item);
    // remove 'new' highlight after animation
    setTimeout(function(){ item.classList.remove('new'); }, 1500);
    // cap feed length
    while (feed.children.length > 100) feed.lastChild.remove();
  }

  /* ---------- events table ---------- */
  async function loadEvents () {
    var q = new URLSearchParams();
    if (state.filters.category) q.set('category', state.filters.category);
    if (state.filters.severity) q.set('severity', state.filters.severity);
    if (state.filters.ip) q.set('ip', state.filters.ip);
    if (state.filters.status) q.set('status', state.filters.status);
    if (state.filters.date) q.set('date', state.filters.date);
    q.set('limit', state.eventLimit);
    q.set('offset', (state.eventsPage - 1) * state.eventLimit);
    var d = await api('/events?' + q.toString());
    if (!d) return;
    state.eventsTotal = d.total;
    renderEventsTable(d.rows);
    renderPagination();
  }

  function renderEventsTable (rows) {
    var tbody = $('#events-table tbody');
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty">No events match the current filters</td></tr>';
      return;
    }
    tbody.innerHTML = rows.map(function(e){
      return '<tr class="clickable" data-id="' + e.id + '">' +
        '<td class="mono">' + esc(e.event_uid) + '</td>' +
        '<td>' + fmtTime(e.created_at) + '</td>' +
        '<td>' + esc(e.category) + '</td>' +
        '<td><span class="badge ' + badgeCls(e.severity) + '">' + esc(e.severity) + '</span></td>' +
        '<td class="mono">' + esc(e.source_ip) + '</td>' +
        '<td class="mono">' + esc(e.method) + '</td>' +
        '<td>' + esc(e.endpoint) + '</td>' +
        '<td><span class="badge ' + statusBadgeCls(e.status) + '">' + esc(e.status) + '</span></td>' +
      '</tr>';
    }).join('');
    $$('#events-table tbody tr').forEach(function(tr){
      tr.addEventListener('click', function(){ openEventDrawer(parseInt(tr.dataset.id, 10)); });
    });
  }

  function renderPagination () {
    var totalPages = Math.ceil(state.eventsTotal / state.eventLimit) || 1;
    $('#flt-page-info').textContent = 'Page ' + state.eventsPage + ' / ' + totalPages;
    $('#flt-prev').disabled = state.eventsPage <= 1;
    $('#flt-next').disabled = state.eventsPage >= totalPages;
  }

  async function loadEventFilters () {
    var d = await api('/rules');
    if (!d) return;
    state.categoryOptions = d.map(function(r){ return r.category; }).filter(function(c,i,a){ return a.indexOf(c)===i; });
    var sel = $('#flt-category');
    var cur = sel.value;
    sel.innerHTML = '<option value="">All</option>' + state.categoryOptions.map(function(c){
      return '<option value="' + esc(c) + '">' + esc(c) + '</option>';
    }).join('');
    sel.value = cur;
  }

  function applyEventFilters () {
    state.filters.category = $('#flt-category').value;
    state.filters.severity = $('#flt-severity').value;
    state.filters.ip = $('#flt-ip').value.trim();
    state.filters.status = $('#flt-status').value;
    state.filters.date = $('#flt-date').value;
    state.eventsPage = 1;
    loadEvents();
  }

  function resetEventFilters () {
    state.filters = { category:'', severity:'', ip:'', status:'', date:'' };
    $('#flt-category').value = '';
    $('#flt-severity').value = '';
    $('#flt-ip').value = '';
    $('#flt-status').value = '';
    $('#flt-date').value = '';
    state.eventsPage = 1;
    loadEvents();
  }

  /* ---------- event drawer ---------- */
  async function openEventDrawer (id) {
    var d = await api('/events/' + id);
    if (!d) return;
    renderEventDrawer(d);
    $('#event-drawer').classList.add('open');
  }

  function closeEventDrawer () {
    $('#event-drawer').classList.remove('open');
  }

  function renderEventDrawer (e) {
    $('#drawer-title').textContent = 'Event ' + esc(e.event_uid);
    $('#drawer-meta').textContent = fmtTime(e.created_at) + ' · ' + esc(e.category) + ' · ' + esc(e.source_ip);
    $('#d-evt-uid').textContent = esc(e.event_uid);
    $('#d-cat').textContent = esc(e.category);
    $('#d-rule').textContent = esc(e.rule_key);
    $('#d-ip').textContent = esc(e.source_ip);
    $('#d-method').textContent = esc(e.method);
    $('#d-endpoint').textContent = esc(e.endpoint);
    $('#d-time').textContent = fmtTime(e.created_at);
    $('#d-score').textContent = e.threat_score;
    $('#d-sev-badge').className = 'badge ' + badgeCls(e.severity);
    $('#d-sev-badge').textContent = esc(e.severity);
    $('#d-score-bar i').style.width = e.threat_score + '%';
    $('#d-score-bar').className = 'score-bar ' + e.severity.toLowerCase();

    var sel = $('#d-status-select');
    sel.innerHTML = ['open','reviewing','resolved','ignored'].map(function(s){
      return '<option value="' + s + '"' + (s===e.status?' selected':'') + '>' + s.charAt(0).toUpperCase() + s.slice(1) + '</option>';
    }).join('');
    sel.onchange = function(){ updateEventStatus(e.id, sel.value); };

    var evWrap = $('#d-evidence');
    var evidence = e.evidence || [];
    if (!evidence.length) {
      evWrap.innerHTML = '<div class="empty">No evidence recorded</div>';
      return;
    }
    evWrap.innerHTML = evidence.map(function(h){
      var sev = h.score >= 70 ? 'critical' : h.score >= 40 ? 'high' : h.score >= 20 ? 'medium' : '';
      return '<div class="evidence-item ' + sev + '">' +
        '<div class="ev-head"><strong>' + esc(h.label) + '</strong><span class="mono" style="color:var(--text-faint);font-size:11px;">field: ' + esc(h.field) + ' · score: ' + h.score + '</span></div>' +
        '<div style="color:var(--text-dim); font-size:12px; margin-bottom:4px;">' + esc(h.evidence) + '</div>' +
        (h.matched ? '<pre>' + esc(h.matched) + '</pre>' : '') +
      '</div>';
    }).join('');
  }

  async function updateEventStatus (id, status) {
    try {
      await api('/events/' + id + '/status', { method: 'PATCH', body: JSON.stringify({ status: status }) });
      toast('Status updated');
      loadEvents();
    } catch (err) { toast(err.message, true); }
  }

  /* ---------- detection rules ---------- */
  async function loadRules () {
    var d = await api('/rules');
    if (!d) return;
    var wrap = $('#rules-table');
    if (!d.length) { wrap.innerHTML = '<div class="empty">No rules configured</div>'; return; }
    wrap.innerHTML = '<table class="responsive"><thead><tr><th>Key</th><th>Name</th><th>Category</th><th>Base Score</th><th>Enabled</th><th>Actions</th></tr></thead><tbody>' +
      d.map(function(r){
        return '<tr>' +
          '<td class="mono">' + esc(r.rule_key) + '</td>' +
          '<td>' + esc(r.name) + '</td>' +
          '<td>' + esc(r.category) + '</td>' +
          '<td class="mono">' + r.base_score + '</td>' +
          '<td><label class="switch"><input type="checkbox" ' + (r.enabled?'checked':'') + ' data-key="' + esc(r.rule_key) + '"><span class="track"></span></label></td>' +
          '<td><button class="btn btn-sm" data-edit="' + esc(r.rule_key) + '">Edit</button></td>' +
        '</tr>';
      }).join('') + '</tbody></table>';
    $$('#rules-table input[data-key]').forEach(function(inp){
      inp.addEventListener('change', function(){ toggleRule(inp.dataset.key, inp.checked); });
    });
    $$('#rules-table button[data-edit]').forEach(function(btn){
      btn.addEventListener('click', function(){ openRuleEditor(btn.dataset.edit); });
    });
  }

  async function toggleRule (key, enabled) {
    try {
      await api('/rules/' + key, { method: 'PATCH', body: JSON.stringify({ enabled: enabled }) });
      toast('Rule ' + (enabled ? 'enabled' : 'disabled'));
    } catch (err) {
      toast(err.message, true);
      loadRules();
    }
  }

  function openRuleEditor (key) {
    // fetch full rule
    api('/rules').then(function(rules){
      var r = rules.find(function(x){ return x.rule_key === key; });
      if (!r) return;
      var cfg = r.config || {};
      var patterns = (cfg.patterns || []).join('\n');
      var html = '<div style="display:flex; flex-direction:column; gap:12px;">' +
        '<div><label class="field-label">Patterns (one per line, max 200)</label><textarea style="min-height:160px; font-family:monospace; font-size:12px;" id="edit-patterns">' + esc(patterns) + '</textarea></div>' +
        '<div class="kv"><span class="k">Base Score</span><span class="v"><input type="number" id="edit-score" min="0" max="100" value="' + r.base_score + '" style="width:80px;"></span></div>' +
        '<div class="kv"><span class="k">Enabled</span><span class="v"><label class="switch"><input type="checkbox" id="edit-enabled" ' + (r.enabled?'checked':'') + '><span class="track"></span></label></span></div>' +
      '</div>';
      showModal('Edit Rule: ' + esc(r.name), html, function(){
        var newPatterns = $('#edit-patterns').value.split('\n').map(function(s){return s.trim();}).filter(Boolean).slice(0,200);
        var newScore = parseInt($('#edit-score').value, 10) || 0;
        var newEnabled = $('#edit-enabled').checked;
        api('/rules/' + key, { method: 'PATCH', body: JSON.stringify({ enabled: newEnabled, base_score: newScore, config: { patterns: newPatterns } }) })
          .then(function(){ toast('Rule updated'); loadRules(); })
          .catch(function(err){ toast(err.message, true); });
      });
    });
  }

  /* ---------- IP lists ---------- */
  async function loadIps () {
    var d = await api('/ips');
    if (!d) return;
    var tbody = $('#ip-table tbody');
    if (!d.length) { tbody.innerHTML = '<tr><td colspan="6" class="empty">No entries</td></tr>'; return; }
    tbody.innerHTML = d.map(function(r){
      return '<tr>' +
        '<td class="mono">' + esc(r.ip) + '</td>' +
        '<td><span class="badge ' + (r.list_type==='allow'?'badge-resolved':'badge-critical') + '">' + esc(r.list_type) + '</span></td>' +
        '<td>' + esc(r.note || '—') + '</td>' +
        '<td class="mono">' + esc(r.created_by || '—') + '</td>' +
        '<td>' + fmtTime(r.created_at) + '</td>' +
        '<td><button class="btn btn-sm btn-danger" data-del="' + r.id + '">Remove</button></td>' +
      '</tr>';
    }).join('');
    $$('#ip-table button[data-del]').forEach(function(btn){
      btn.addEventListener('click', function(){ deleteIp(btn.dataset.del); });
    });
  }

  async function addIp () {
    var ip = $('#ip-new-ip').value.trim();
    var type = $('#ip-new-type').value;
    var note = $('#ip-new-note').value.trim();
    if (!ip) return toast('Enter an IP address', true);
    try {
      await api('/ips', { method: 'POST', body: JSON.stringify({ ip: ip, list_type: type, note: note }) });
      toast('Added to ' + type + 'list');
      $('#ip-new-ip').value = ''; $('#ip-new-note').value = '';
      loadIps();
    } catch (err) { toast(err.message, true); }
  }

  async function deleteIp (id) {
    if (!confirm('Remove this IP entry?')) return;
    try {
      await api('/ips/' + id, { method: 'DELETE' });
      toast('Removed');
      loadIps();
    } catch (err) { toast(err.message, true); }
  }

  /* ---------- settings / audit ---------- */
  async function loadSettings () {
    var d = await api('/settings');
    if (!d) return;
    var wrap = $('#settings-body');
    wrap.innerHTML = '<div style="display:flex; flex-direction:column; gap:12px;">' +
      '<div class="kv"><span class="k">Environment</span><span class="v mono">' + esc(d.env) + '</span></div>' +
      '<div class="kv"><span class="k">Event Score Threshold</span><span class="v mono">' + d.eventScoreThreshold + '</span></div>' +
      '<div class="kv"><span class="k">Session Max Age</span><span class="v mono">' + (d.sessionMaxAgeMs / 36e5).toFixed(1) + ' hours</span></div>' +
      '<div class="kv"><span class="k">Trust Proxy</span><span class="v mono">' + (d.trustProxy ? 'yes' : 'no') + '</span></div>' +
    '</div>';
    loadAudit();
  }

  async function loadAudit () {
    var d = await api('/audit?limit=100');
    if (!d) return;
    var wrap = $('#audit-body');
    if (!d.length) { wrap.innerHTML = '<div class="empty">No audit entries</div>'; return; }
    wrap.innerHTML = '<table class="responsive"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Detail</th><th>Source IP</th></tr></thead><tbody>' +
      d.map(function(a){
        return '<tr>' +
          '<td>' + fmtTime(a.created_at) + '</td>' +
          '<td class="mono">' + esc(a.actor || '—') + '</td>' +
          '<td>' + esc(a.action) + '</td>' +
          '<td>' + esc(a.detail) + '</td>' +
          '<td class="mono">' + esc(a.source_ip || '—') + '</td>' +
        '</tr>';
      }).join('') + '</tbody></table>';
  }

  /* ---------- generic modal ---------- */
  function showModal (title, bodyHtml, onConfirm) {
    var d = document.createElement('div');
    d.className = 'overlay';
    d.innerHTML = '<div class="drawer">' +
      '<div class="drawer-head"><h3>' + esc(title) + '</h3><button class="btn btn-sm" data-close>Close</button></div>' +
      '<div class="drawer-body">' + bodyHtml + '</div>' +
      '<div style="display:flex; justify-content:flex-end; gap:8px; padding:16px 20px; border-top:1px solid var(--border-soft);">' +
        '<button class="btn" data-cancel>Cancel</button>' +
        '<button class="btn btn-primary" data-ok>Confirm</button>' +
      '</div></div>';
    document.body.appendChild(d);
    function close(){ d.remove(); }
    d.querySelector('[data-close]').onclick = close;
    d.querySelector('[data-cancel]').onclick = close;
    d.querySelector('[data-ok]').onclick = function(){ onConfirm(); close(); };
    d.onclick = function(e){ if (e.target===d) close(); };
    requestAnimationFrame(function(){ d.classList.add('open'); });
  }

  /* ---------- init ---------- */
  function init () {
      // Hide admin controls for public read-only demo
  document.head.insertAdjacentHTML('beforeend', '<style>.btn-danger, [data-edit] { display: none !important; }</style>');
    // view switching
    $$('.nav a').forEach(function(a){
      a.addEventListener('click', function(ev){
        ev.preventDefault();
        showView(a.dataset.view);
        if (window.innerWidth <= 720) $('#sidebar').classList.remove('open');
      });
    });
    $('#menu-btn').addEventListener('click', function(){ $('#sidebar').classList.toggle('open'); });
    $('#logout-btn').addEventListener('click', logout);

    // events filters
    $('#flt-apply').addEventListener('click', applyEventFilters);
    $('#flt-reset').addEventListener('click', resetEventFilters);
    $('#flt-prev').addEventListener('click', function(){ if (state.eventsPage>1){ state.eventsPage--; loadEvents(); }});
    $('#flt-next').addEventListener('click', function(){ state.eventsPage++; loadEvents(); });

    // IP add
    $('#ip-add').addEventListener('click', addIp);

    // start
    loadCsrf().then(getMe).then(function(){
      connectWs();
      showView('overview');
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
