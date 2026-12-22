// zfw module frontend — single-page UI for the ZFW host firewall plus the
// security dashboard. The daemon binds 127.0.0.1 and registers a gateway
// route, so the API is reachable same-origin under /v2/zfw — no CORS.

const API_BASE = (location.pathname.startsWith('/modules/') ||
                  location.pathname.startsWith('/v2/zfw'))
  ? '/v2/zfw/api'
  : './api';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"]/g,
    c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

function setStatus(msg, kind = '') {
  const el = $('#status');
  el.textContent = msg;
  el.className = kind;
  if (msg) setTimeout(() => {
    if (el.textContent === msg) { el.textContent = ''; el.className = ''; }
  }, 4500);
}

async function api(path, opts = {}) {
  // The ZimaOS gateway does not attach the session token to module calls,
  // so the daemon's auth middleware needs it sent explicitly.
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  const tok = localStorage.getItem('access_token');
  if (tok) headers['Authorization'] = 'Bearer ' + tok;
  const r = await fetch(API_BASE + path, { ...opts, headers });
  // The auth middleware answers 401 in plain text ("invalid session: token
  // expired"), the handlers answer errors as JSON {error}. Read the body once
  // as text so both reach the user instead of a bare "HTTP 401".
  const text = await r.text().catch(() => '');
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (_) { data = {}; }
  if (r.status === 401) setSessionExpired(true, text.trim());
  else if (r.ok) setSessionExpired(false);
  if (!r.ok) {
    const err = new Error((data && data.error) || text.trim() || `HTTP ${r.status}`);
    err.status = r.status;
    throw err;
  }
  return data;
}

// A ZimaOS access token lives 3 hours (exp - iat = 10800 s, measured on
// ZimaOS 1.8.0). When the one in localStorage has run out, every call
// answers 401 and before v1.0.31 the only trace was the browser console.
// Show it above the tabs instead; the next successful call hides it again,
// so a token renewed in another dashboard tab clears the notice by itself.
let sessionExpired = false;
function setSessionExpired(on, reason = '') {
  sessionExpired = on;
  const el = $('#session-banner');
  if (!el) return;
  el.hidden = !on;
  if (!on) { el.innerHTML = ''; return; }
  el.innerHTML = '<b>Your ZimaOS session has expired or is missing.</b> ' +
    'Reload the ZimaOS dashboard and sign in again if it asks.' +
    (reason ? ` <small class="mono">(${esc(reason)})</small>` : '') +
    ' <button class="btn-secondary" id="session-reload">Reload</button>';
  $('#session-reload').addEventListener('click', () => {
    try { window.top.location.reload(); } catch (_) { location.reload(); }
  });
}

/* ---------- tabs ---------- */
function showTab(name) {
  const btn = $(`.tab-btn[data-tab="${name}"]`);
  if (!btn) return;
  $$('.tab-btn').forEach(b => { b.classList.remove('active'); b.setAttribute('aria-selected', 'false'); });
  $$('.tab-panel').forEach(p => p.classList.remove('active'));
  btn.classList.add('active');
  btn.setAttribute('aria-selected', 'true');
  $('#tab-' + name).classList.add('active');
}
$$('.tab-btn').forEach(btn => btn.addEventListener('click', () => showTab(btn.dataset.tab)));
// The ZimaOS dashboard card for a new app port opens index.html#apps.
if (location.hash === '#apps') showTab('exposure');

/* ---------- firewall ---------- */
function fwItem(label, val, kind) {
  let right;
  if (typeof val === 'boolean') {
    let cls = 'dot-off', sym = '✗';
    if (val) { cls = kind === 'warn' ? 'dot-warn' : 'dot-ok'; sym = kind === 'warn' ? '!' : '✓'; }
    right = `<span class="dot ${cls}">${sym}</span>`;
  } else {
    right = `<span class="num">${esc(val)}</span>`;
  }
  return `<div class="sg-item"><span class="sg-label">${esc(label)}</span>${right}</div>`;
}

async function loadFirewall() {
  const d = await api('/status');
  $('#app-version').textContent = 'v' + (d.version || '?');
  const fw = d.firewall || {};
  const on = !!(fw.active && fw.hooked);
  const sfw = $('#stat-fw');
  sfw.textContent = on ? 'active' : 'off';
  sfw.className = 'stat-num ' + (on ? 'ok' : 'crit');
  $('#fw-status').innerHTML =
    fwItem('Firewall active', on) +
    fwItem('IPv6 protection', !!fw.ipv6_active) +
    fwItem('Boot-persistent', !!fw.service_enabled) +
    fwItem('INPUT rules', fw.input_rules || 0) +
    fwPosition('INPUT position', fw.hooked, fw.input_position, fw.input_before) +
    fwPosition('IPv6 INPUT position', fw.ipv6_active, fw.ipv6_input_position, fw.ipv6_input_before) +
    fwItem('DOCKER-USER DROPs', fw.docker_drops || 0) +
    fwItem('Dead-man armed', !!fw.deadman, 'warn');
  loadFeedsCard().catch(() => {});
}

/* ---------- blocklist feeds card (Firewall tab) ---------- */
// Only feeds a rule actually uses are shown; a host without feed rules
// keeps the card hidden. "Live" means the set is loaded in the kernel —
// i.e. the rules were applied — and the counters are what those rules
// have matched so far. The switch for a feed is its rule: disable the
// rule on the Rules tab, then apply.
async function loadFeedsCard() {
  const card = $('#fw-feeds');
  let list;
  try { list = await api('/feeds'); } catch (e) { card.hidden = true; return; }
  feedCatalogue = list;
  const used = list.filter(f => (f.rules || []).length);
  if (!used.length) { card.hidden = true; return; }
  const fmtBytes = b => b >= 1 << 30 ? (b / (1 << 30)).toFixed(1) + ' GB' : b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + ' MB' : b >= 1024 ? (b / 1024).toFixed(1) + ' KB' : b + ' B';
  const rel = iso => {
    if (!iso) return '';
    const d = (new Date(iso) - Date.now()) / 60000;
    if (Math.abs(d) < 1) return 'now';
    const h = Math.round(Math.abs(d) / 60), m = Math.round(Math.abs(d));
    const s = h >= 1 ? h + ' h' : m + ' min';
    return d > 0 ? 'in ' + s : s + ' ago';
  };
  const rows = used.map(f => {
    const m = f.meta || {};
    let state, cls;
    if (f.live) { state = `live — ${f.live.entries} networks, ${f.live.packets} packets blocked (${fmtBytes(f.live.bytes)})`; cls = 'ok'; }
    else if (f.cached) { state = `cached, ${m.entries} networks — not live until the rules are applied`; cls = 'warn'; }
    else { state = 'not fetched yet — apply the rules to load it'; cls = 'warn'; }
    const removed = f.cached ? `${m.dropped} special-use and ${m.protected || 0} host-specific entries removed` : '';
    const when = f.cached ? `fetched ${rel(m.fetched)}${f.next_refresh ? ', next refresh ' + rel(f.next_refresh) : ''}` : '';
    return `<div class="feed-row">
      <div class="feed-main"><span class="feed-name">${esc(f.name)}</span>
        <span class="feed-state ${cls}">${esc(state)}</span>
        <span class="feed-sub">${esc([removed, when].filter(Boolean).join(' · '))}</span>
        <span class="feed-sub">used by: ${esc(f.rules.join(', '))}</span></div>
    </div>`;
  }).join('');
  card.innerHTML = `<div class="feed-head"><span class="sg-label">Blocklist feeds</span>
    <button id="btn-feeds-refresh" class="btn-secondary btn-small">Update now</button></div>${rows}`;
  card.hidden = false;
  $('#btn-feeds-refresh').addEventListener('click', async () => {
    const b = $('#btn-feeds-refresh'); b.disabled = true; setStatus('Refreshing feeds…');
    try { await api('/feeds/refresh', { method: 'POST', body: '{}' }); setStatus('Feeds refreshed', 'ok'); }
    catch (e) { setStatus('Feed refresh failed: ' + e.message, 'err'); }
    b.disabled = false; loadFeedsCard().catch(() => {});
  });
}

// Where ZFW's chain sits in INPUT. ZFW inserts itself first and never
// re-asserts that, so a tool that later inserts ahead of it runs before ZFW —
// harmless for a stricter chain, a silent bypass for a permissive one. Show
// the number, colour it, and list what runs ahead so the operator can judge.
function fwPosition(label, hooked, pos, before) {
  if (!hooked) return fwItem(label, 'not hooked');
  const ahead = Array.isArray(before) ? before : [];
  const cls = pos === 1 ? 'num ok' : 'num warn';
  const title = ahead.length ? ' title="Ahead of ZFW: ' + esc(ahead.join(' · ')) + '"' : '';
  const note = ahead.length
    ? `<span class="sg-note">${ahead.length} rule${ahead.length === 1 ? '' : 's'} ahead: ${esc(ahead.map(r => r.replace(/^-j /, '')).join(', '))}</span>`
    : '';
  return `<div class="sg-item"${title}><span class="sg-label">${esc(label)}${note}</span><span class="${cls}">#${esc(pos)}</span></div>`;
}

async function doFw(path, body, msg) {
  setStatus(msg);
  $$('#tab-firewall .action-row button').forEach(b => b.disabled = true);
  try {
    const d = await api(path, { method: 'POST', body: JSON.stringify(body || {}) });
    const out = $('#fw-output');
    out.hidden = false;
    out.textContent = String(d.output || d.status || '').trim() || '(no output)';
    setStatus(d.status || 'OK', 'ok');
    // Refresh failures must not clobber the action's success status —
    // during a Safe-Apply that would read as "apply failed" and could
    // stop the user from clicking Confirm before the dead-man reverts.
    try {
      await loadFirewall();
      await loadExposure();
      await loadAudit();
    } catch (e) {
      setStatus((d.status || 'OK') + ' — stats refresh failed: ' + e.message, 'ok');
    }
  } catch (e) {
    setStatus('Error: ' + e.message, 'err');
  } finally {
    $$('#tab-firewall .action-row button').forEach(b => b.disabled = false);
  }
}

$('#btn-apply-safe').addEventListener('click', () => doFw('/apply', { safe: true }, 'Safe-Apply running…'));
$('#btn-apply').addEventListener('click', () => doFw('/apply', { safe: false }, 'Apply running…'));
$('#btn-commit').addEventListener('click', () => doFw('/commit', {}, 'Confirming…'));
$('#btn-revert').addEventListener('click', () => {
  if (!confirm('Really remove the firewall completely? The host will be unfiltered afterwards.')) return;
  doFw('/revert', {}, 'Removing firewall…');
});

/* ---------- rules ---------- */
let ruleSet = null;
let rulesDirty = false;
// IPv6 coverage for the *saved* rule set, from /rules/v6. The daemon derives
// it from the compiler's own emitters, so it describes what ip6tables will
// actually carry — not a second guess made here in the browser. Null while
// it has not been fetched (or when the endpoint is missing, e.g. an older
// daemon behind a newer UI), in which case every IPv6 hint stays hidden.
let v6Audit = null;

async function loadRules() {
  ensureFeedOptions().catch(() => {});
  // Fetched in parallel: the audit is advisory, so a failure must not stop
  // the rule table from rendering.
  const [rs, audit] = await Promise.all([
    api('/rules'),
    api('/rules/v6').catch(() => null),
  ]);
  ruleSet = rs;
  if (!Array.isArray(ruleSet.rules)) ruleSet.rules = [];
  v6Audit = audit;
  rulesDirty = false;
  renderRules();
}

// v6ReasonText maps a V6RuleStatus.reason to what the user can do about it.
// A badge that only says "not applied to IPv6" would be a riddle; each of
// these has a different answer.
const V6_REASON = {
  'ipv4-source': 'Not applied to IPv6: an IPv4 address or range cannot be matched on ip6tables. '
    + 'Set this rule’s source to “Any” (or to an IPv6 range) if the service must be reachable over IPv6.',
  'country-source': 'Not applied to IPv6: country matching uses IPv4-only address sets. '
    + 'Add a second rule with source “Any” if the service must be reachable over IPv6.',
  'docker-all-ports': 'Not applied to IPv6: “All ports” on the Docker zone is deliberately not widened '
    + 'to the host’s IPv6 input chain, which would also expose host services. List the ports explicitly instead.',
  'no-ports': 'Not applied to IPv6: the rule matches no port.',
};

function v6StatusFor(id) {
  if (!v6Audit || !Array.isArray(v6Audit.rules)) return null;
  return v6Audit.rules.find(s => s.id === id) || null;
}

// v6Badge marks a rule that will not reach ip6tables. Silence here was the
// v1.0.21 bug: the rule table showed “Allow 443” for rules that no IPv6
// packet ever matched, so the table looked like proof and was not.
function v6Badge(rule) {
  const st = v6StatusFor(rule.id);
  if (!st || st.mirrored) return '';
  const tip = V6_REASON[st.reason] || 'Not applied to IPv6.';
  return ` <span class="v6-pill" title="${esc(tip)}">IPv4 only</span>`;
}

// v6Banner warns about the state where the rule table and the firewall
// disagree completely: a deny-by-default set, a host that really is on the
// public IPv6 internet, and not one rule that reaches ZFW-IN6. Every
// inbound IPv6 connection is then dropped regardless of what the rows say.
// Suppressed on IPv4-only hosts (where it would be noise) and on an empty
// rule set (where there is nothing yet to fix).
function v6Banner() {
  if (!v6Audit || !v6Audit.blind || !v6Audit.global_ipv6) return '';
  if (!ruleSet.rules.length) return '';
  return `<div class="threat-banner v6-banner">
    <span class="threat-icon" aria-hidden="true">&#9888;</span>
    <b>No rule reaches IPv6 &mdash; every inbound IPv6 connection is dropped.</b>
    This host has a public IPv6 address and the default policy is Deny, but none of the rules below
    apply to the IPv6 chain (ZFW-IN6). A client that resolves your domain to an AAAA record is blocked
    even though the rule reads “Allow”, while the same service stays reachable from the LAN over IPv4.
    Rules marked <span class="v6-pill">IPv4 only</span> cannot match IPv6 &mdash; give at least one rule
    the source “Any” or an IPv6 range. Drops are logged with the prefix <code>ZFW-IN6-DROP</code>.
  </div>`;
}

function markDirty() { rulesDirty = true; renderRules(); }

function ruleIndex(id) { return ruleSet.rules.findIndex(r => r.id === id); }

function renderRules() {
  if (!ruleSet) return;
  const dp = ruleSet.default_policy || 'deny';
  const n = ruleSet.rules.length;
  const rows = ruleSet.rules.map((r, i) => {
    const actCls = r.action === 'allow' ? 'act-allow' : 'act-deny';
    const actLbl = r.action === 'allow' ? 'Allow' : 'Deny';
    const src = sourceText(r.source);
    let ports = 'All';
    if (r.ports && r.ports.type === 'list') ports = esc((r.ports.list || []).join(', '));
    else if (r.ports && r.ports.type === 'range') ports = esc(r.ports.from + '–' + r.ports.to);
    const zone = { auto: 'Auto', host: 'Host', docker: 'Docker' }[r.zone] || esc(r.zone);
    const noteBadge = r.notes
      ? ` <span class="note-pill" title="${esc(r.notes)}">note</span>`
      : '';
    const schedBadge = r.schedule
      ? ` <span class="sched-pill" title="Active ${esc(r.schedule.from)}–${esc(r.schedule.to)}${r.schedule.days && r.schedule.days.length ? ' on ' + esc(r.schedule.days.join(',')) : ' every day'}">${esc(r.schedule.from)}–${esc(r.schedule.to)}</span>`
      : '';
    const dirBadge = r.direction === 'outbound'
      ? ' <span class="dir-pill dir-out" title="Outbound — applies to traffic FROM this host / its containers">&rarr;</span>'
      : '';
    const ctrBadge = r.container_id
      ? ` <span class="ctr-pill" title="Bound to container ${esc(r.container_id)} — ports resolved live at compile">${esc(r.container_id)}</span>`
      : '';
    return `<tr class="${r.enabled ? '' : 'rule-off'}" data-id="${esc(r.id)}">
      <td class="mono">${i + 1}</td>
      <td>${dirBadge}${esc(r.name)}${noteBadge}${schedBadge}${ctrBadge}</td>
      <td><span class="actbadge ${actCls}">${actLbl}</span></td>
      <td class="mono">${src}${v6Badge(r)}</td>
      <td class="mono">${ports} <span class="proto">${esc(r.protocol)}</span></td>
      <td>${zone}</td>
      <td><label class="switch"><input type="checkbox" ${r.enabled ? 'checked' : ''} data-act="toggle"><span></span></label></td>
      <td class="rule-ops">
        <button data-act="up" ${i === 0 ? 'disabled' : ''} title="up">▲</button>
        <button data-act="down" ${i === n - 1 ? 'disabled' : ''} title="down">▼</button>
      </td>
      <td><button data-act="edit" class="btn-secondary">Edit</button></td>
      <td><button data-act="del" class="btn-danger" title="delete">×</button></td>
    </tr>`;
  }).join('');
  $('#rules-panel').innerHTML = `
    ${v6Banner()}
    <div class="card defpol">
      <span class="defpol-lbl">Default action for unmatched LAN traffic:</span>
      <label><input type="radio" name="defpol" value="deny" ${dp === 'deny' ? 'checked' : ''}> Deny <small>(allowlist)</small></label>
      <label><input type="radio" name="defpol" value="allow" ${dp === 'allow' ? 'checked' : ''}> Allow <small>(blocklist)</small></label>
    </div>
    <div class="action-row">
      <button id="btn-new-rule" class="btn-primary">+ New rule</button>
      <button id="btn-templates" class="btn-secondary" title="Pick from a catalog of pre-built rules (block VNC, block NFS, allow common services)">Templates</button>
      <button id="btn-recommended-defaults" class="btn-secondary" title="Replace all rules with the recommended starter set (auto-detected LAN, deny default, 5 baseline allow rules)">Recommended defaults</button>
      <button id="btn-backup-rules" class="btn-secondary" title="Download the currently saved rules.json as a timestamped JSON file">Backup</button>
      <button id="btn-restore-rules" class="btn-secondary" title="Restore rules from a previously downloaded JSON file (replaces current rules)">Restore&hellip;</button>
      <input type="file" id="restore-file" accept="application/json,.json" hidden>
      <button id="btn-diff-rules" class="btn-secondary" ${rulesDirty ? '' : 'disabled'} title="Show what Save rules will change vs the currently saved rules.json">Diff</button>
      <button id="btn-save-rules" class="btn-secondary${rulesDirty ? ' dirty' : ''}">Save rules</button>
      <button id="btn-push-peers" class="btn-secondary" hidden title="Push the currently saved rules.json to every configured follower host (multi-host sync, opt-in)">Push to peers</button>
      <span class="save-hint"${rulesDirty ? '' : ' hidden'}>unsaved changes — save, then Safe-Apply on the Firewall tab</span>
    </div>
    <table class="tbl rules-tbl"><thead><tr>
      <th>#</th><th>Name</th><th>Action</th><th>Source</th><th>Ports</th><th>Zone</th>
      <th>Enabled</th><th>Order</th><th></th><th></th>
    </tr></thead><tbody>${rows || '<tr><td colspan="10" class="loading">No rules yet — use “+ New rule”.</td></tr>'}</tbody></table>`;
  wireRules();
}

function wireRules() {
  $$('input[name="defpol"]').forEach(rb => rb.addEventListener('change', () => {
    ruleSet.default_policy = rb.value;
    markDirty();
  }));
  $('#btn-new-rule').addEventListener('click', () => openRuleEditor(null));
  $('#btn-templates').addEventListener('click', openTemplatesPicker);
  $('#btn-recommended-defaults').addEventListener('click', applyRecommendedDefaults);
  $('#btn-backup-rules').addEventListener('click', backupRules);
  $('#btn-restore-rules').addEventListener('click', () => $('#restore-file').click());
  $('#restore-file').addEventListener('change', restoreRulesFromFile);
  $('#btn-diff-rules').addEventListener('click', openDiffView);
  $('#btn-save-rules').addEventListener('click', saveRules);
  $('#btn-push-peers').addEventListener('click', pushToPeers);
  // Multi-host sync is opt-in: surface the button only when peers.json has
  // entries. A daemon with no peers configured returns []; the button
  // stays hidden so a fresh install never sees it.
  api('/peers').then(ps => {
    if (Array.isArray(ps) && ps.length > 0) {
      const btn = $('#btn-push-peers');
      if (btn) {
        btn.hidden = false;
        btn.title = `Push the currently saved rules.json to ${ps.length} configured follower host${ps.length === 1 ? '' : 's'} (${ps.map(p => p.name).join(', ')})`;
      }
    }
  }).catch(() => { /* silent — peers is best-effort */ });
  $$('#rules-panel tbody tr[data-id]').forEach(tr => {
    const id = tr.dataset.id;
    tr.querySelectorAll('[data-act]').forEach(el => {
      const evt = el.dataset.act === 'toggle' ? 'change' : 'click';
      el.addEventListener(evt, () => ruleAction(id, el.dataset.act));
    });
  });
}

function ruleAction(id, act) {
  const i = ruleIndex(id);
  if (i < 0) return;
  const rs = ruleSet.rules;
  if (act === 'toggle') {
    rs[i].enabled = !rs[i].enabled;
    markDirty();
  } else if (act === 'del') {
    if (!confirm(`Delete rule “${rs[i].name}”?`)) return;
    rs.splice(i, 1);
    markDirty();
  } else if (act === 'up' && i > 0) {
    [rs[i - 1], rs[i]] = [rs[i], rs[i - 1]];
    markDirty();
  } else if (act === 'down' && i < rs.length - 1) {
    [rs[i + 1], rs[i]] = [rs[i], rs[i + 1]];
    markDirty();
  } else if (act === 'edit') {
    openRuleEditor(rs[i]);
  }
}

// openTemplatesPicker fetches the curated template catalog and renders
// it in a modal. Each card shows the template's name, category,
// description and rule count plus an "Add" button. Clicking "Add"
// appends the template's rules to the local rule set (with fresh
// order numbers); the user still has to click Save rules + Safe-Apply.
async function openTemplatesPicker() {
  const m = $('#templates-modal');
  const list = $('#tmpl-list');
  list.innerHTML = '<div class="loading">Loading templates&hellip;</div>';
  m.hidden = false;
  let templates;
  try {
    templates = await api('/rules/templates');
  } catch (e) {
    list.innerHTML = `<p class="rm-error">Failed to load templates: ${esc(e.message)}</p>`;
    return;
  }
  list.innerHTML = templates.map((t, i) => `
    <div class="tmpl-card" data-idx="${i}">
      <div class="tmpl-head">${esc(t.name)}<span class="tmpl-cat ${esc(t.category)}">${esc(t.category)}</span></div>
      <button class="btn-primary tmpl-add" data-idx="${i}">Add</button>
      <div class="tmpl-desc">${esc(t.description)}</div>
      <div class="tmpl-meta">${t.rules.length} rule${t.rules.length === 1 ? '' : 's'}</div>
    </div>`).join('');
  $$('#tmpl-list .tmpl-add').forEach(btn => {
    btn.addEventListener('click', () => {
      const t = templates[parseInt(btn.dataset.idx, 10)];
      addTemplate(t);
      m.hidden = true;
    });
  });
  $('#tmpl-close').onclick = () => { m.hidden = true; };
  // Backdrop click closes the modal — same pattern as the rule editor.
  m.onclick = (ev) => { if (ev.target === m) m.hidden = true; };
}

// addTemplate appends a template's rules to the local rule set with
// fresh order numbers spaced 10 apart above the current max. IDs come
// pre-set from the server so two clicks on the same template produce
// independent rules in the table.
function addTemplate(t) {
  if (!ruleSet || !Array.isArray(ruleSet.rules)) ruleSet.rules = [];
  let maxOrder = 0;
  for (const r of ruleSet.rules) if ((r.order || 0) > maxOrder) maxOrder = r.order;
  t.rules.forEach((r, i) => {
    ruleSet.rules.push({ ...r, order: maxOrder + 10 * (i + 1) });
  });
  setStatus(`Added template "${t.name}" (${t.rules.length} rule${t.rules.length === 1 ? '' : 's'}). Review, then click Save rules.`, 'ok');
  markDirty();
}

// backupRules downloads the current SAVED rules (the server-side rules.json,
// not the local dirty state) as a timestamped JSON file. The filename
// carries the date so a folder of backups stays self-describing without
// embedded metadata; the file content is the raw RuleSet exactly as the
// daemon serves it, so restoring is a single POST /api/rules.
async function backupRules() {
  let snapshot;
  try {
    snapshot = await api('/rules');
  } catch (e) {
    setStatus('Backup failed: ' + e.message, 'err');
    return;
  }
  const ts = new Date().toISOString().replace(/[:.]/g, '-').replace(/T/, '_').slice(0, 19);
  const filename = `zfw-rules-${ts}.json`;
  const blob = new Blob([JSON.stringify(snapshot, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a); a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  const count = (snapshot.rules || []).length;
  setStatus(`Backup downloaded: ${filename} (${count} rule${count === 1 ? '' : 's'}).`, 'ok');
}

// restoreRulesFromFile reads a previously downloaded backup, validates
// the shape client-side, asks the user to confirm the overwrite, then
// POSTs to /api/rules. Server-side Validate runs again on the way in,
// so a tampered file still gets rejected with a clear error.
async function restoreRulesFromFile(ev) {
  const f = ev.target.files && ev.target.files[0];
  ev.target.value = ''; // clear the picker so the same file can be re-selected
  if (!f) return;
  let parsed;
  try {
    parsed = JSON.parse(await f.text());
  } catch (e) {
    setStatus('Restore failed: file is not valid JSON.', 'err');
    return;
  }
  if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.rules) ||
      (parsed.default_policy !== 'deny' && parsed.default_policy !== 'allow')) {
    setStatus('Restore failed: file does not look like a zfw rules backup ' +
              '(expecting { default_policy, rules: [...] }).', 'err');
    return;
  }
  const incoming = parsed.rules.length;
  const current = (ruleSet && ruleSet.rules) ? ruleSet.rules.length : 0;
  if (!confirm(`Restore ${incoming} rule${incoming === 1 ? '' : 's'} from "${f.name}"?\n\n` +
               `This replaces the current ${current} rule${current === 1 ? '' : 's'} ` +
               `on the server. The firewall is NOT re-applied automatically — you still ` +
               `have to Safe-Apply on the Firewall tab after the restore.`)) return;
  setStatus('Restoring rules…');
  try {
    await api('/rules', { method: 'POST', body: JSON.stringify(parsed) });
    setStatus(`Restored ${incoming} rule${incoming === 1 ? '' : 's'} — now Safe-Apply on the Firewall tab.`, 'ok');
    await loadRules();
  } catch (e) {
    setStatus('Restore failed: ' + e.message, 'err');
  }
}

// ruleSignature collapses the semantic content of a rule to a single
// string for equality testing. Excludes id (may be empty for not-yet-
// saved rules) and order (renumbered on save), so two rules with the
// same effect but different positions count as identical.
function ruleSignature(r) {
  if (!r) return '';
  return JSON.stringify({
    enabled: r.enabled !== false,
    name: r.name || '',
    action: r.action || '',
    source: r.source || {},
    ports: r.ports || {},
    protocol: r.protocol || '',
    zone: r.zone || '',
    notes: r.notes || '',
    schedule: r.schedule || null,
    log: !!r.log,
    rate_limit: r.rate_limit || null,
    direction: r.direction || 'inbound',
    container_id: r.container_id || '',
  });
}

// loadContainerOptions populates the rule editor's "Bind to
// container" picker from the live docker inventory served by
// /api/system/containers. selected is the currently-bound id or
// name to pre-select. Network errors are silent — the picker
// degrades to "no containers detected".
async function loadContainerOptions(selected) {
  const sel = $('#rm-container');
  // Reset to just the "none" option while we fetch. The currently-bound
  // container is inserted synchronously and pre-selected so the binding
  // survives a Save before the fetch resolves, a fetch error, and a
  // container that is stopped (absent from the live inventory) — all
  // three would otherwise silently strip container_id from the rule.
  sel.innerHTML = '<option value="">— none (use the ports above) —</option>';
  if (selected) {
    const opt = document.createElement('option');
    opt.value = selected;
    opt.textContent = `${selected} (currently bound)`;
    sel.appendChild(opt);
    sel.value = selected;
  }
  let cs = [];
  try { cs = await api('/system/containers'); } catch (_) { /* silent */ }
  if (!Array.isArray(cs) || cs.length === 0) return;
  for (const c of cs) {
    const val = c.name || c.id;
    if (val === selected) {
      // Live entry replaces the synthetic placeholder's label.
      const ports = (c.ports && c.ports.length) ? ` [${c.ports.join(', ')}]` : '';
      sel.options[1].textContent = `${val} — ${c.image}${ports}`;
      continue;
    }
    const opt = document.createElement('option');
    opt.value = val;
    const ports = (c.ports && c.ports.length) ? ` [${c.ports.join(', ')}]` : '';
    opt.textContent = `${val} — ${c.image}${ports}`;
    sel.appendChild(opt);
  }
}

// ruleSummary returns a one-line human description of a rule —
// "Allow tcp 22 from 192.168.1.0/24 (Host)" — used in diff rows.
function ruleSummary(r) {
  const verb = r.action === 'deny' ? 'Deny' : 'Allow';
  const src = (r.source && r.source.type && r.source.type !== 'any')
    ? `from ${r.source.type === 'feed' ? feedName(r.source.value) : (r.source.value || r.source.type)}`
    : 'from any';
  let ports;
  if (!r.ports || r.ports.type === 'all') ports = 'all ports';
  else if (r.ports.type === 'range') ports = `${r.ports.from}–${r.ports.to}`;
  else ports = (r.ports.list || []).join(',');
  const zone = { auto: 'Auto', host: 'Host', docker: 'Docker' }[r.zone] || r.zone;
  let sched = '';
  if (r.schedule) {
    const days = (r.schedule.days && r.schedule.days.length) ? r.schedule.days.join(',') : 'every day';
    sched = ` @ ${r.schedule.from}-${r.schedule.to} ${days}`;
  }
  return `${verb} ${r.protocol || '?'} ${ports} ${src} [${zone}]${sched}`;
}

// computeDiff compares the saved snapshot (server-side rules.json)
// against the local rule set in memory and returns a list of changes.
// Each entry has a `type` field: "policy" (default_policy changed),
// "added" (rule in local but not saved), "removed" (rule saved but
// not local), "changed" (same id, different content).
function computeDiff(saved, local) {
  const changes = [];
  const savedPol = (saved && saved.default_policy) || 'deny';
  const localPol = (local && local.default_policy) || 'deny';
  if (savedPol !== localPol) changes.push({ type: 'policy', from: savedPol, to: localPol });

  const savedById = {};
  for (const r of (saved.rules || [])) if (r.id) savedById[r.id] = r;
  const localById = {};
  for (const r of (local.rules || [])) if (r.id) localById[r.id] = r;

  for (const r of (local.rules || [])) {
    if (!r.id) { changes.push({ type: 'added', rule: r }); continue; }
    if (!savedById[r.id]) { changes.push({ type: 'added', rule: r }); continue; }
    if (ruleSignature(savedById[r.id]) !== ruleSignature(r)) {
      changes.push({ type: 'changed', before: savedById[r.id], after: r });
    }
  }
  for (const id of Object.keys(savedById)) {
    if (!localById[id]) changes.push({ type: 'removed', rule: savedById[id] });
  }
  return changes;
}

// openDiffView fetches the currently saved rule set and renders the
// changes against the local in-memory ruleSet. Read-only: the modal
// has no action other than Close — the user reviews and then clicks
// Save rules in the action row when ready.
async function openDiffView() {
  const m = $('#diff-modal');
  const list = $('#diff-list');
  list.innerHTML = '<div class="loading">Computing diff&hellip;</div>';
  m.hidden = false;
  let saved;
  try {
    saved = await api('/rules');
  } catch (e) {
    list.innerHTML = `<p class="rm-error">Failed to load the saved rules: ${esc(e.message)}</p>`;
    return;
  }
  const changes = computeDiff(saved, ruleSet || { rules: [], default_policy: 'deny' });
  if (changes.length === 0) {
    list.innerHTML = '<p class="rm-hint">No changes — the local rule set matches what is saved on disk.</p>';
  } else {
    const parts = changes.map(c => {
      if (c.type === 'policy') {
        return `<div class="diff-row diff-changed">
          <span class="diff-mark">~</span>
          <div><div class="diff-title">Default policy</div>
            <div class="diff-detail"><span class="diff-from">${esc(c.from)}</span> → <span class="diff-to">${esc(c.to)}</span></div>
          </div></div>`;
      }
      if (c.type === 'added') {
        return `<div class="diff-row diff-added">
          <span class="diff-mark">+</span>
          <div><div class="diff-title">${esc(c.rule.name || '(unnamed)')}</div>
            <div class="diff-detail">${esc(ruleSummary(c.rule))}</div>
          </div></div>`;
      }
      if (c.type === 'removed') {
        return `<div class="diff-row diff-removed">
          <span class="diff-mark">−</span>
          <div><div class="diff-title">${esc(c.rule.name || '(unnamed)')}</div>
            <div class="diff-detail">${esc(ruleSummary(c.rule))}</div>
          </div></div>`;
      }
      // changed
      return `<div class="diff-row diff-changed">
        <span class="diff-mark">~</span>
        <div><div class="diff-title">${esc(c.after.name || '(unnamed)')}</div>
          <div class="diff-detail"><span class="diff-from">${esc(ruleSummary(c.before))}</span></div>
          <div class="diff-detail"><span class="diff-to">${esc(ruleSummary(c.after))}</span></div>
        </div></div>`;
    });
    const counts = changes.reduce((a, c) => (a[c.type] = (a[c.type] || 0) + 1, a), {});
    const summary = Object.entries(counts)
      .map(([k, v]) => `${v} ${k}`).join(', ');
    list.innerHTML = `<div class="diff-summary">${esc(summary)}</div>${parts.join('')}`;
  }
  $('#diff-close').onclick = () => { m.hidden = true; };
  m.onclick = (ev) => { if (ev.target === m) m.hidden = true; };
}

// applyRecommendedDefaults replaces the current rules with the server's
// recommended starter set (auto-detected LAN, deny-default, 5 allow-rules
// for the services a ZimaOS host typically must keep reachable). Confirms
// before overwriting existing rules; the user still has to click Safe-Apply
// on the Firewall tab for the rules to take effect.
async function applyRecommendedDefaults() {
  if (ruleSet && Array.isArray(ruleSet.rules) && ruleSet.rules.length > 0) {
    if (!confirm('Replace all current rules with the recommended starter set?\n\n' +
                 '5 baseline rules will be installed (ZimaOS Web UI, SSH, Samba TCP, Samba UDP, mDNS).\n' +
                 'Default policy will become deny.')) return;
  }
  setStatus('Applying recommended defaults…');
  try {
    // R3-9: ?confirm=1 is required server-side so a stray automation
    // can't overwrite a saved rule set without an explicit acknowledgement.
    await api('/rules/defaults?confirm=1', { method: 'POST' });
    setStatus('Defaults installed — review here, then Safe-Apply on the Firewall tab.', 'ok');
    await loadRules();
  } catch (e) {
    setStatus('Error: ' + e.message, 'err');
  }
}

async function saveRules() {
  ruleSet.rules.forEach((r, i) => { r.order = (i + 1) * 10; });
  setStatus('Saving rules…');
  try {
    await api('/rules', { method: 'POST', body: JSON.stringify(ruleSet) });
    setStatus('Rules saved — now Safe-Apply on the Firewall tab', 'ok');
    await loadRules();
    // Exposure and Audit compare saved with live: a save changes their answer
    // ("not yet applied") although nothing was applied (fixed in v1.0.28).
    await runTab('exposure', loadExposure);
    await runTab('audit', loadAudit);
  } catch (e) {
    setStatus('Error: ' + e.message, 'err');
  }
}

// pushToPeers fans out the currently saved rules.json to every configured
// follower via /api/peers/push. The endpoint reads rules.json off disk
// itself — so a user with unsaved local changes pushes the LAST SAVED
// set, not their in-flight edits. The result is one row per peer (ok or
// error string), surfaced via a status message rather than a modal so
// it stays consistent with the other action-row buttons.
async function pushToPeers() {
  const ps = await api('/peers').catch(() => []);
  if (!ps || ps.length === 0) {
    setStatus('No peers configured — set ZFW_PEERS to a peers.json file', 'err');
    return;
  }
  if (!confirm(`Push the currently saved rules.json to ${ps.length} peer${ps.length === 1 ? '' : 's'}?\n\n` +
               ps.map(p => `• ${p.name} (${p.url})`).join('\n') + '\n\n' +
               'Each peer must still Safe-Apply afterwards.')) return;
  setStatus(`Pushing rules to ${ps.length} peer${ps.length === 1 ? '' : 's'}…`);
  try {
    const results = await api('/peers/push', { method: 'POST' });
    const ok = results.filter(r => r.ok).map(r => r.name);
    const fail = results.filter(r => !r.ok);
    let msg = '';
    if (ok.length > 0) msg += `Pushed to: ${ok.join(', ')}. `;
    if (fail.length > 0) {
      msg += `Failed: ${fail.map(r => `${r.name} (${r.error || `HTTP ${r.code}`})`).join('; ')}.`;
    }
    setStatus(msg || 'Done.', fail.length === 0 ? 'ok' : 'err');
  } catch (e) {
    setStatus('Push failed: ' + e.message, 'err');
  }
}

/* ---------- rule editor modal ---------- */
let editingRuleId = null;

function openRuleEditor(rule) {
  const isEdit = !!(rule && rule.id);
  editingRuleId = isEdit ? rule.id : null;
  $('#rm-title').textContent = isEdit ? 'Edit rule' : 'New rule';
  const r = rule || {
    name: '', action: 'allow',
    source: { type: 'range', value: (ruleSet && ruleSet.lan) || '' },
    ports: { type: 'list', list: [] },
    protocol: 'tcp', zone: 'auto', enabled: true,
  };
  $('#rm-name').value = r.name || '';
  $('#rm-action').value = r.action || 'allow';
  $('#rm-srctype').value = (r.source && r.source.type) || 'any';
  $('#rm-srcval').value = (r.source && r.source.value) || '';
  ensureFeedOptions().then(() => {
    if (r.source && r.source.type === 'feed') $('#rm-feed').value = r.source.value || '';
  });
  $('#rm-porttype').value = (r.ports && r.ports.type) || 'list';
  $('#rm-portval').value = ((r.ports && r.ports.list) || []).join(', ');
  $('#rm-portfrom').value = (r.ports && r.ports.from) || '';
  $('#rm-portto').value = (r.ports && r.ports.to) || '';
  $('#rm-proto').value = r.protocol || 'tcp';
  $('#rm-zone').value = r.zone || 'auto';
  $('#rm-enabled').checked = r.enabled !== false;
  $('#rm-notes').value = r.notes || '';
  // Direction (v0.5.6). Empty / "inbound" both render as inbound;
  // updateModalFields flips the Source label to "Destination / peer"
  // when outbound is selected.
  $('#rm-direction').value = r.direction === 'outbound' ? 'outbound' : 'inbound';
  // Container binding (v0.5.7). Populate the picker from the live
  // docker inventory on every editor-open so a newly-started
  // container appears without a UI refresh. Best-effort: empty
  // inventory just leaves the only option as "none".
  loadContainerOptions(r.container_id || '');
  // v0.4.4 advanced fields. Per-rule log: simple checkbox. Per-rule
  // rate-limit: collapsible fieldset with conn/seconds inputs that
  // round-trip the RateLimit pointer.
  $('#rm-log').checked = !!r.log;
  const rl = r.rate_limit || null;
  $('#rm-ratelimit-on').checked = !!rl;
  $('#rm-ratelimit-fld').hidden = !rl;
  $('#rm-ratelimit-conn').value = (rl && rl.conn) || 3;
  $('#rm-ratelimit-secs').value = (rl && rl.seconds) || 1;
  // Schedule: load the optional time-window into the fieldset; an
  // absent schedule means always-on (the checkbox stays unchecked
  // and the fieldset stays collapsed).
  const sch = r.schedule || null;
  $('#rm-schedule-on').checked = !!sch;
  $('#rm-schedule-fld').hidden = !sch;
  $('#rm-schedule-from').value = (sch && sch.from) || '08:00';
  $('#rm-schedule-to').value = (sch && sch.to) || '18:00';
  const days = (sch && Array.isArray(sch.days)) ? sch.days : [];
  $$('#rm-schedule-days input').forEach(cb => { cb.checked = days.indexOf(cb.value) !== -1; });
  $('#rm-error').hidden = true;
  updateModalFields();
  $('#rule-modal').hidden = false;
  $('#rm-name').focus();
}

// openRuleEditorForPort prefills the editor from an exposed port (Exposure tab).
function openRuleEditorForPort(port) {
  openRuleEditor({
    id: '', name: 'Port ' + port, action: 'allow',
    source: { type: 'any', value: '' },
    ports: { type: 'list', list: [port] },
    protocol: 'tcp', zone: 'auto', enabled: true,
  });
}

// openDenyEditorForPort is the Exposure-tab "→ Deny" one-click quick
// action: open the rule editor pre-filled for a flat deny on the given
// port. The user still has to Save rules + Safe-Apply — the prefill
// just removes the field-by-field setup so blocking an exposed port
// from the LAN takes two clicks instead of seven.
function openDenyEditorForPort(port) {
  openRuleEditor({
    id: '', name: 'Block port ' + port, action: 'deny',
    source: { type: 'any', value: '' },
    ports: { type: 'list', list: [port] },
    protocol: 'tcp', zone: 'auto', enabled: true,
  });
}

/* ---------- blocklist feeds (fixed catalogue, GET /api/feeds) ---------- */
let feedCatalogue = null;
async function ensureFeedOptions() {
  if (feedCatalogue) return feedCatalogue;
  try {
    feedCatalogue = await api('/feeds');
  } catch (e) {
    feedCatalogue = [];
  }
  const sel = $('#rm-feed');
  sel.innerHTML = feedCatalogue.map(f => {
    const state = f.cached && f.meta ? ` — ${f.meta.entries} networks cached` : ' — not fetched yet';
    return `<option value="${esc(f.id)}">${esc(f.name)}${esc(state)}</option>`;
  }).join('');
  return feedCatalogue;
}
function feedName(id) {
  const f = (feedCatalogue || []).find(x => x.id === id);
  return f ? f.name : id;
}
// Source column text for the rules table.
function sourceText(src) {
  if (!src || src.type === 'any') return 'Any';
  if (src.type === 'feed') return 'Feed: ' + esc(feedName(src.value));
  return esc(src.value);
}

function updateModalFields() {
  const st = $('#rm-srctype').value;
  const isGeo = st === 'country';
  const isFeed = st === 'feed';
  const pt = $('#rm-porttype').value;
  const isOut = $('#rm-direction').value === 'outbound';
  $('#rm-srcval-fld').hidden = st === 'any' || isFeed;
  $('#rm-feed-fld').hidden = !isFeed;
  $('#rm-portval-fld').hidden = pt !== 'list';
  $('#rm-portrange-fld').hidden = pt !== 'range';
  $('#rm-geo-hint').hidden = !isGeo;
  $('#rm-feed-hint').hidden = !isFeed;
  $('#rm-feed-label').textContent = isOut ? 'Destination feed (block egress to)' : 'Feed (block sources on)';
  if (isFeed) ensureFeedOptions();
  // Source label semantics flip with direction: outbound rules apply
  // against the destination peer, not the source.
  $('#rm-source-label').textContent = isOut ? 'Destination / peer' : 'Source';
  if (isGeo) {
    $('#rm-srcval-label').textContent = isOut
      ? 'Destination country codes (ISO, comma-separated)'
      : 'Country codes (ISO, comma-separated)';
  } else {
    $('#rm-srcval-label').textContent = isOut ? 'Destination address' : 'Source address';
  }
  $('#rm-srcval').placeholder = isGeo ? 'DE, RU, CN' : '192.168.1.0/24';
}

function closeRuleEditor() { $('#rule-modal').hidden = true; }

function modalError(msg) {
  const e = $('#rm-error');
  e.textContent = msg;
  e.hidden = false;
}

function isIP(s) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(o => +o <= 255);
}
function isCIDR(s) {
  const m = /^(.+)\/(\d{1,2})$/.exec(s);
  return !!m && isIP(m[1]) && +m[2] <= 32;
}

function saveRuleFromEditor() {
  const name = $('#rm-name').value.trim();
  if (!name) return modalError('Name is required.');
  const srctype = $('#rm-srctype').value;
  let srcval = $('#rm-srcval').value.trim();
  if (srctype === 'ip' && !isIP(srcval)) return modalError('Source IP is invalid.');
  if (srctype === 'range' && !isCIDR(srcval)) return modalError('Source range must be a CIDR (e.g. 192.168.1.0/24).');
  if (srctype === 'feed') {
    srcval = $('#rm-feed').value;
    if (!srcval) return modalError('Choose a blocklist feed.');
  }
  if (srctype === 'country') {
    const codes = srcval.split(/[\s,]+/).filter(Boolean);
    if (!codes.length) return modalError('Enter at least one country code.');
    if (codes.some(c => !/^[A-Za-z]{2}$/.test(c))) {
      return modalError('Country code = 2 letters (ISO-3166, e.g. DE).');
    }
    srcval = codes.map(c => c.toUpperCase()).join(',');
  }
  const porttype = $('#rm-porttype').value;
  let list = [];
  let portFrom = 0, portTo = 0;
  if (porttype === 'list') {
    list = $('#rm-portval').value.split(/[\s,]+/).filter(Boolean).map(Number);
    if (!list.length) return modalError('Enter at least one port.');
    if (list.some(p => !Number.isInteger(p) || p < 1 || p > 65535)) {
      return modalError('Invalid port — allowed range is 1–65535.');
    }
  } else if (porttype === 'range') {
    portFrom = Number($('#rm-portfrom').value);
    portTo   = Number($('#rm-portto').value);
    if (!Number.isInteger(portFrom) || portFrom < 1 || portFrom > 65535) {
      return modalError('Port range: "from" must be 1–65535.');
    }
    if (!Number.isInteger(portTo) || portTo < 1 || portTo > 65535) {
      return modalError('Port range: "to" must be 1–65535.');
    }
    if (portFrom > portTo) {
      return modalError('Port range: "from" must be ≤ "to".');
    }
  }
  const portsObj = { type: porttype, list: list };
  if (porttype === 'range') { portsObj.from = portFrom; portsObj.to = portTo; }
  const notes = $('#rm-notes').value.trim();
  if (notes.length > 256) return modalError('Notes are capped at 256 characters.');
  // v0.4.4 advanced fields. Same nil-pointer contract as Schedule:
  // only attach when the user opted in, so existing rules stay
  // byte-equal on the wire after a save-roundtrip with no edits to
  // these fields.
  const logOn = $('#rm-log').checked;
  let rateLimit = null;
  if ($('#rm-ratelimit-on').checked) {
    const conn = Number($('#rm-ratelimit-conn').value);
    const secs = Number($('#rm-ratelimit-secs').value);
    if (!Number.isInteger(conn) || conn < 1 || conn > 1000) {
      return modalError('Rate-limit: max conns must be 1–1000.');
    }
    if (!Number.isInteger(secs) || secs < 1 || secs > 3600) {
      return modalError('Rate-limit: seconds must be 1–3600.');
    }
    rateLimit = { conn, seconds: secs };
  }
  // Schedule: only attached when the checkbox is on, so existing
  // rules without a window stay schedule-less on the wire (matches
  // the backend's omitempty + nil-pointer contract).
  let schedule = null;
  if ($('#rm-schedule-on').checked) {
    const from = $('#rm-schedule-from').value;
    const to = $('#rm-schedule-to').value;
    if (!/^\d{2}:\d{2}$/.test(from) || !/^\d{2}:\d{2}$/.test(to)) {
      return modalError('Schedule: From and To must be HH:MM.');
    }
    const days = $$('#rm-schedule-days input').filter(cb => cb.checked).map(cb => cb.value);
    schedule = { from, to, days };
  }
  const rule = {
    id: editingRuleId || '',
    enabled: $('#rm-enabled').checked,
    name,
    action: $('#rm-action').value,
    source: { type: srctype, value: srctype === 'any' ? '' : srcval },
    ports: portsObj,
    protocol: $('#rm-proto').value,
    zone: $('#rm-zone').value,
    notes,
  };
  if (logOn) rule.log = true;
  if (rateLimit) rule.rate_limit = rateLimit;
  if (schedule) rule.schedule = schedule;
  if ($('#rm-direction').value === 'outbound') rule.direction = 'outbound';
  const cid = $('#rm-container').value;
  if (cid) rule.container_id = cid;
  if (editingRuleId) {
    const i = ruleIndex(editingRuleId);
    if (i >= 0) {
      rule.order = ruleSet.rules[i].order;
      ruleSet.rules[i] = rule;
    }
  } else {
    rule.order = (ruleSet.rules.length + 1) * 10;
    ruleSet.rules.push(rule);
  }
  closeRuleEditor();
  markDirty();
  setStatus('Rule added — click “Save rules” to keep it.', 'ok');
}

$('#rm-cancel').addEventListener('click', closeRuleEditor);
$('#rm-save').addEventListener('click', saveRuleFromEditor);
$('#rm-srctype').addEventListener('change', updateModalFields);
$('#rm-direction').addEventListener('change', updateModalFields);
$('#rm-schedule-on').addEventListener('change', e => {
  $('#rm-schedule-fld').hidden = !e.target.checked;
});
$('#rm-ratelimit-on').addEventListener('change', e => {
  $('#rm-ratelimit-fld').hidden = !e.target.checked;
});
$('#rm-porttype').addEventListener('change', updateModalFields);
$('#rule-modal').addEventListener('click', e => {
  if (e.target.id === 'rule-modal') closeRuleEditor();
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && !$('#rule-modal').hidden) closeRuleEditor();
});

/* ---------- exposure ---------- */
async function loadExposure() {
  const d = await api('/exposure');
  let exposed = 0, blocked = 0;
  // reach is the LIVE verdict (v1.0.27): judged from the ruleset the engine
  // last applied, not from the saved rules. "restricted" = reachable only from
  // the listed sources; "unverified" = the firewall is active but there is no
  // record of what it applied, so a block cannot be vouched for.
  const map = {
    lan: ['badge-lan', 'LAN'],
    restricted: ['badge-restricted', 'restricted'],
    blocked: ['badge-blocked', 'blocked'],
    unverified: ['badge-unverified', 'unverified'],
    local: ['badge-local', 'localhost'],
  };
  const pendingText = {
    'rules-not-applied': 'Your saved rules give a different answer for this port — they are not applied yet. Click Safe-Apply.',
    'published-after-apply': 'This container port was published after the last apply. It is closed by the catch-all for new container ports until a rule allows it and you apply.',
    'app-decision': 'An app uses this port and no rule covers it yet. Decide who may reach it — the answer takes effect right away.',
  };
  const rows = d.map(s => {
    // restricted still counts as exposed: someone on the network can connect.
    if (s.reach === 'lan' || s.reach === 'restricted') exposed++;
    if (s.reach === 'blocked') blocked++;
    const [cls, lbl] = map[s.reach] || map.local;
    let title = '';
    if (s.reach === 'restricted') title = 'Reachable only from: ' + (s.sources || []).join(', ');
    if (s.reach === 'unverified') title = 'The firewall is active, but ZFW has no record of what it applied (first start after an update, or applied by an older version). Apply once to verify.';
    const pendLabel = { 'published-after-apply': 'new since apply', 'app-decision': 'decide' }[s.pending] || 'not yet applied';
    const pend = s.pending
      ? ` <span class="badge ${s.pending === 'app-decision' ? 'badge-decide' : 'badge-pending'}" title="${esc(pendingText[s.pending] || s.pending)}">${pendLabel}</span>`
      : '';
    const appName = s.app ? ` <span class="exp-app" title="${esc(s.app.key)}">${esc(s.app.title)}</span>` : '';
    return `<tr>
      <td class="mono">${esc(s.port)}</td>
      <td>${esc(s.proc || '—')}${appName}</td>
      <td class="mono">${esc(s.bind)}</td>
      <td><span class="badge ${cls}"${title ? ` title="${esc(title)}"` : ''}>${lbl}</span>${pend}</td>
      <td class="exp-actions">
        ${s.pending === 'app-decision' && s.app ? appButtons(s.app.key) : ''}
        <button class="btn-secondary exp-rule" data-port="${esc(s.port)}" title="Open rule editor pre-filled for this port">+ Rule</button>
        <button class="btn-secondary exp-deny" data-port="${esc(s.port)}" title="Open rule editor pre-filled to block this port from the LAN">&rarr; Deny</button>
      </td>
    </tr>`;
  }).join('');
  const se = $('#stat-exposed');
  se.textContent = exposed;
  se.className = 'stat-num ' + (exposed > 10 ? 'warn' : '');
  const sb = $('#stat-blocked');
  sb.textContent = blocked;
  sb.className = 'stat-num ok';
  $('#exposure-list').innerHTML = d.length
    ? `<table class="tbl"><thead><tr><th>Port</th><th>Process</th><th>Bind</th><th>Reachable</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
    : '<div class="loading">No listening ports found.</div>';
  $$('#exposure-list .exp-rule').forEach(b => b.addEventListener('click',
    () => openRuleEditorForPort(parseInt(b.dataset.port, 10))));
  $$('#exposure-list .exp-deny').forEach(b => b.addEventListener('click',
    () => openDenyEditorForPort(parseInt(b.dataset.port, 10))));
  wireAppButtons($('#exposure-list'));
}

/* ---------- new app ports (v1.0.28) ---------- */
// A container that publishes a port no rule covers is asked about here, in
// the banner above the tabs and on the ZimaOS dashboard. Each answer becomes
// an ordinary rule (Rules tab) and takes effect at once through ZFW's app
// chains — no apply, so no other saved-but-untested edit goes live with it.
const appAnswerTitle = {
  lan: 'Reachable from your LAN only',
  any: 'Reachable from every source that can reach this host',
  block: 'Closed for everyone',
};
function appButtons(key) {
  return `<span class="app-answer">` +
    `<button class="btn-secondary app-btn" data-key="${esc(key)}" data-answer="lan" title="${appAnswerTitle.lan}">LAN only</button>` +
    `<button class="btn-secondary app-btn app-btn-any" data-key="${esc(key)}" data-answer="any" title="${appAnswerTitle.any}">Everyone</button>` +
    `<button class="btn-secondary app-btn app-btn-block" data-key="${esc(key)}" data-answer="block" title="${appAnswerTitle.block}">Block</button>` +
    `</span>`;
}
function wireAppButtons(root) {
  if (!root) return;
  root.querySelectorAll('.app-btn').forEach(b => b.addEventListener('click', () => decideApp(b.dataset.key, b.dataset.answer)));
}
async function decideApp(key, answer) {
  // The answer is written into rules.json on the server. Unsaved edits in the
  // Rules tab would overwrite it on their next "Save rules" — refuse instead.
  if (rulesDirty) {
    setStatus('Save or discard your unsaved rule changes first — the answer is saved as a rule.', 'err');
    showTab('rules');
    return;
  }
  setStatus('Saving answer…');
  try {
    await api('/apps/decide', { method: 'POST', body: JSON.stringify({ key, answer }) });
    setStatus({ lan: 'Saved: LAN only', any: 'Saved: open to everyone', block: 'Saved: blocked' }[answer] + ' — in effect now, and kept as a rule.', 'ok');
  } catch (e) {
    setStatus('Error: ' + e.message, 'err');
  }
  await runTab('apps', loadApps);
  await runTab('rules', loadRules);
  await runTab('exposure', loadExposure);
  await runTab('audit', loadAudit);
}
async function loadApps() {
  const d = await api('/apps');
  const mode = $('#apps-mode');
  if (mode && document.activeElement !== mode) mode.value = d.mode || 'lan';
  const entries = d.entries || [];
  const pending = entries.filter(e => e.state === 'pending' && e.present);
  const answered = entries.filter(e => e.state !== 'pending' && e.present);
  const word = { lan: 'LAN only', any: 'everyone', block: 'blocked' };
  const row = e => `<tr>
      <td>${esc(e.title)}</td>
      <td class="mono">${esc(e.port)}/${esc(e.proto)}</td>
      <td>${esc(e.zone === 'host' ? 'host network' : 'published')}</td>
      <td>${e.state === 'pending'
        ? `<span class="badge badge-decide">decide</span> ${e.open ? 'reachable from your LAN for now' : 'blocked for now'}${e.held ? ' — was running before ZFW asked about it' : ''}`
        : esc(word[e.state] || e.state)}</td>
      <td class="exp-actions">${appButtons(e.key)}</td>
    </tr>`;
  const list = $('#apps-list');
  if (list) {
    list.innerHTML = (pending.length || answered.length)
      ? `<table class="tbl"><thead><tr><th>App</th><th>Port</th><th>Kind</th><th>Status</th><th></th></tr></thead><tbody>${pending.map(row).join('')}${answered.map(row).join('')}</tbody></table>`
      : '<div class="loading">No open questions. ZFW asks here when an app uses a port no rule covers.</div>';
    wireAppButtons(list);
  }
  const banner = $('#apps-banner');
  if (banner) {
    banner.hidden = pending.length === 0;
    if (pending.length) {
      const names = pending.slice(0, 3).map(e => `${esc(e.title)} (${esc(e.port)}/${esc(e.proto)})`).join(', ');
      banner.innerHTML = `<b>${pending.length} app port${pending.length === 1 ? '' : 's'} waiting for your decision:</b> ${names}${pending.length > 3 ? ', …' : ''} ` +
        `<button class="btn-secondary" id="apps-banner-go">Decide</button>`;
      $('#apps-banner-go').addEventListener('click', () => { showTab('exposure'); $('#apps-panel').scrollIntoView({ block: 'start' }); });
    }
  }
}
const appsModeSel = $('#apps-mode');
if (appsModeSel) appsModeSel.addEventListener('change', async () => {
  try {
    await api('/apps', { method: 'POST', body: JSON.stringify({ mode: appsModeSel.value }) });
    setStatus(appsModeSel.value === 'lan'
      ? 'New app ports are reachable from your LAN until you decide.'
      : 'New app ports stay blocked until you decide.', 'ok');
  } catch (e) {
    setStatus('Error: ' + e.message, 'err');
  }
  await runTab('apps', loadApps);
  await runTab('exposure', loadExposure);
});
// The questions arrive while the page is open (an app is installed in
// another tab); poll the small /apps endpoint, not the whole dashboard.
setInterval(() => { if (!document.hidden) runTab('apps', loadApps); }, 30000);

/* ---------- audit ---------- */
async function loadAudit() {
  const d = await api('/audit');
  const order = { open: 0, mitigated: 1, fixed: 2 };
  d.sort((a, b) => (order[a.status] - order[b.status]) || a.id.localeCompare(b.id));
  let open = 0;
  const rows = d.map(f => {
    if (f.status === 'open') open++;
    const sev = { HIGH: 'sev-high', MED: 'sev-med', LOW: 'sev-low' }[f.sev] || 'sev-low';
    const st = { open: 'st-open', mitigated: 'st-mit', fixed: 'st-fixed' }[f.status] || 'st-open';
    const stl = { open: 'open', mitigated: 'LAN-blocked', fixed: 'fixed' }[f.status] || f.status;
    return `<div class="finding ${st}">
      <div class="finding-head">
        <span class="sev ${sev}">${esc(f.sev)}</span>
        <span class="fid">${esc(f.id)}</span>
        <span class="ftitle">${esc(f.title)}</span>
        <span class="fstatus ${st}">${esc(stl)}</span>
      </div>
      <p class="fdetail">${esc(f.detail)}</p>
      ${renderHistory(f.history)}
    </div>`;
  }).join('');
  const sf = $('#stat-findings');
  sf.textContent = open;
  sf.className = 'stat-num ' + (open > 0 ? 'warn' : 'ok');
  $('#audit-list').innerHTML = rows || '<div class="loading">No findings.</div>';
}

// renderHistory turns a finding's status timeline into a compact
// inline summary. Hidden entirely on first sight (≤1 entry — the
// posture has never flipped, no story to tell); otherwise shows the
// chain of transitions as "open → fixed → open (since 2026-05-22)".
// The "since" is the timestamp of the LATEST entry — the moment the
// current status began. Date-only formatting keeps it scannable.
function renderHistory(history) {
  if (!Array.isArray(history) || history.length < 2) return '';
  const arrow = ' → ';
  const chain = history.map(e => esc(e.status)).join(arrow);
  const since = (history[history.length - 1].ts || '').slice(0, 10);
  return `<p class="fhistory" title="Status timeline (max 20 entries kept on disk).">
    History: ${chain}${since ? ` <span class="fhistory-since">(since ${esc(since)})</span>` : ''}
  </p>`;
}

/* ---------- events ---------- */

// topN counts occurrences of pick(ev) across events and returns the
// n entries with the highest counts as [{key, count}], descending.
// Ties are broken lexicographically on key so renders stay stable
// between refreshes — a flickering top-10 looks like a bug.
function topN(events, pick, n) {
  const m = new Map();
  for (const e of events) {
    const k = pick(e);
    if (k === null || k === undefined || k === '') continue;
    m.set(k, (m.get(k) || 0) + 1);
  }
  return [...m.entries()]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => (b.count - a.count) || (String(a.key) > String(b.key) ? 1 : -1))
    .slice(0, n);
}

// bucketByTime returns an Array of count-per-bucket spanning [start, end),
// each bucket bucketMs wide. Events outside the range are dropped. Used
// by the 24h × 10-minute sparkline above the status bar.
function bucketByTime(events, startMs, endMs, bucketMs) {
  const buckets = new Array(Math.max(0, Math.ceil((endMs - startMs) / bucketMs))).fill(0);
  for (const e of events) {
    const t = new Date(e.time).getTime();
    if (!Number.isFinite(t) || t < startMs || t >= endMs) continue;
    const i = Math.floor((t - startMs) / bucketMs);
    if (i >= 0 && i < buckets.length) buckets[i]++;
  }
  return buckets;
}

// renderSparkline builds an inline SVG of len(buckets) vertical bars
// scaled to the tallest bar. Empty timeline renders as an empty box
// (no SVG noise). Width is fixed-ish via CSS — bar widths derive from
// 100% so the host element controls layout.
function renderSparkline(buckets) {
  if (!buckets.length) return '';
  const max = Math.max(1, ...buckets);
  const w = 100 / buckets.length;
  const bars = buckets.map((c, i) => {
    const h = (c / max) * 100;
    return `<rect x="${(i * w).toFixed(3)}%" y="${(100 - h).toFixed(3)}%" width="${w.toFixed(3)}%" height="${h.toFixed(3)}%"/>`;
  }).join('');
  return `<svg viewBox="0 0 100 100" preserveAspectRatio="none" class="sparkline" aria-hidden="true">${bars}</svg>`;
}

function renderTopList(elId, items, label) {
  const el = $(elId);
  if (!items.length) {
    el.innerHTML = '<div class="ev-top-empty">No data.</div>';
    return;
  }
  const max = items[0].count;
  el.innerHTML = items.map(it => {
    const pct = max > 0 ? (it.count / max) * 100 : 0;
    return `<div class="ev-top-row">
      <span class="ev-top-key mono">${esc(it.key)}</span>
      <span class="ev-top-bar"><span class="ev-top-fill" style="width:${pct.toFixed(1)}%"></span></span>
      <span class="ev-top-count mono">${it.count}</span>
    </div>`;
  }).join('');
}

// flagFor renders an ISO-3166 alpha-2 country code as the matching
// regional-indicator flag emoji. Empty/unknown codes render as a
// neutral placeholder so the column stays aligned without the
// flag-of-undefined-country glyph.
function flagFor(cc) {
  if (!cc || cc.length !== 2) return '';
  const base = 0x1F1E6;
  const A = 'A'.charCodeAt(0);
  return String.fromCodePoint(
    base + (cc.toUpperCase().charCodeAt(0) - A),
    base + (cc.toUpperCase().charCodeAt(1) - A),
  );
}

async function loadEvents() {
  // Fetch the full 24h window once — the sparkline needs the long view
  // and the 1h table is just a slice of the same data. limit=5000 caps
  // the worst-case payload from a noisy host; older events get truncated
  // (the sparkline then under-reports the oldest buckets, which is
  // honest enough for an at-a-glance signal).
  const nowMs = Date.now();
  const since24 = Math.floor(nowMs / 1000) - 86400;
  // Defensive coerce (v0.5.1): api() returns {} on parse failure and
  // null when the server emits a JSON literal `null`. Treat anything
  // non-array as "no events" rather than letting `.filter` /
  // `.map` throw a TypeError that the tab-level try/catch then
  // silently swallows.
  const raw = await api('/events?since=' + since24 + '&limit=5000');
  const all = Array.isArray(raw) ? raw : [];

  // Sparkline: 144 buckets × 10 minutes covering the last 24h.
  const bucketMs = 10 * 60 * 1000;
  const startMs = nowMs - 24 * 3600 * 1000;
  const buckets = bucketByTime(all, startMs, nowMs, bucketMs);
  $('#stat-sparkline').innerHTML = renderSparkline(buckets);

  // 1h slice — drives stat counter, top-N cards, and the events table.
  const oneHourAgo = nowMs - 3600 * 1000;
  const recent = all.filter(e => new Date(e.time).getTime() >= oneHourAgo);

  $('#stat-events').textContent = recent.length;
  $('#stat-events').className = 'stat-num ' + (recent.length > 0 ? 'warn' : 'ok');

  // GeoIP source-flag enrichment (v0.4.5). Batch-resolve every unique
  // source IP in the visible window through /api/geo/lookup, which
  // returns a {ip: country-code} map from the cached geo .zone files.
  // Missing data = "" = no flag. Network errors degrade silently so a
  // broken /api/geo never breaks the events table.
  let countryByIP = {};
  if (recent.length > 0) {
    const uniq = [...new Set(recent.map(e => e.source).filter(Boolean))];
    if (uniq.length > 0) {
      try {
        const got = await api('/geo/lookup?ips=' + uniq.map(encodeURIComponent).join(','));
        if (got && typeof got === 'object' && !Array.isArray(got)) countryByIP = got;
      } catch (_) { /* silent — flags are best-effort */ }
    }
  }

  // Top-N analytics: hidden when there's nothing to summarise, so an
  // empty Events tab stays as clean as before v0.4.1.
  if (recent.length > 0) {
    $('#events-analytics').hidden = false;
    renderTopList('#ev-top-sources', topN(recent, e => e.source, 10));
    renderTopList('#ev-top-ports', topN(recent, e => e.port || null, 10));
  } else {
    $('#events-analytics').hidden = true;
  }

  if (!recent.length) {
    $('#events-list').innerHTML = '<div class="loading">No drops in the last hour. Either nothing is probing your host or the firewall has not been applied yet — Safe-Apply on the Firewall tab installs the log targets.</div>';
    return;
  }
  const zoneMap = {
    host:    ['badge-blocked', 'host'],
    host6:   ['badge-blocked', 'host (v6)'],
    docker:  ['badge-lan',     'docker'],
    docker6: ['badge-lan',     'docker (v6)'],
    // A per-rule LOG line ("Log when this rule fires") is a match, not a
    // drop — the packet went on to the rule's own action. Labelled with the
    // rule id so the operator can tell which rule fired.
    rule:    ['badge-local',   'rule'],
  };
  // Threat banner: counts events that the server-side classifier
  // flagged with port_scan / brute_force tags in the visible window.
  // Hidden when neither pattern fired so the tab stays quiet on a
  // healthy host.
  const threatCounts = { port_scan: new Set(), brute_force: new Set() };
  for (const e of recent) {
    if (!e.threats) continue;
    for (const t of e.threats) {
      if (threatCounts[t]) threatCounts[t].add(e.source || '?');
    }
  }
  const threatBanner = (() => {
    const parts = [];
    if (threatCounts.port_scan.size > 0) {
      parts.push(`<b>${threatCounts.port_scan.size}</b> source${threatCounts.port_scan.size === 1 ? '' : 's'} flagged for port-scan`);
    }
    if (threatCounts.brute_force.size > 0) {
      parts.push(`<b>${threatCounts.brute_force.size}</b> source${threatCounts.brute_force.size === 1 ? '' : 's'} flagged for brute-force`);
    }
    return parts.length
      ? `<div class="threat-banner"><span class="threat-icon" aria-hidden="true">&#9888;</span> ${parts.join(' · ')} <small>(last hour)</small></div>`
      : '';
  })();
  const threatLabel = { port_scan: 'scan', brute_force: 'brute' };
  const rows = recent.map(e => {
    const t = new Date(e.time);
    const ts = t.toLocaleTimeString() + ' ' + t.toLocaleDateString();
    // The fallback branch puts a server-supplied zone straight into the DOM.
    // parseDropLine constrains zone to host|host6|docker today, so this is not
    // reachable — but every other sink in this file escapes, and frontend safety
    // must not quietly depend on a backend validator staying strict.
    let [cls, lbl] = zoneMap[e.zone] || ['badge-local', esc(e.zone || '?')];
    if (e.zone === 'rule' && e.rule) lbl = 'rule ' + esc(e.rule);
    const pills = (e.threats || []).map(tag =>
      `<span class="threat-pill threat-${esc(tag)}" title="Classifier flagged this event with ${esc(tag)}">${esc(threatLabel[tag] || tag)}</span>`
    ).join('');
    const cc = countryByIP[e.source];
    const flag = cc
      ? `<span class="geo-flag" title="Source country: ${esc(cc.toUpperCase())} (from cached geo .zone files)">${flagFor(cc)} ${esc(cc.toUpperCase())}</span>`
      : '';
    return `<tr${e.threats && e.threats.length ? ' class="ev-threat-row"' : ''}>
      <td class="mono">${esc(ts)}</td>
      <td class="mono">${esc(e.source || '?')}${flag}${pills}</td>
      <td class="mono">${e.port || '—'}</td>
      <td>${esc((e.protocol || '').toUpperCase())}</td>
      <td><span class="badge ${cls}">${lbl}</span></td>
    </tr>`;
  }).join('');
  $('#events-list').innerHTML = threatBanner + `<table class="tbl">
    <thead><tr><th>Time</th><th>Source IP</th><th>Dest port</th><th>Proto</th><th>Zone</th></tr></thead>
    <tbody>${rows}</tbody></table>`;
}

/* ---------- conntrack ---------- */
async function loadConntrack() {
  let raw;
  try {
    raw = await api('/conntrack');
  } catch (e) {
    // "Cannot read the table" and "the table is empty" are different facts.
    // Show the daemon's reason instead of guessing at a missing module.
    $('#conntrack-list').innerHTML =
      `<div class="loading">Could not read the connection table: ${esc(e.message)}</div>`;
    throw e;
  }
  const d = Array.isArray(raw) ? raw : [];
  if (!d.length) {
    $('#conntrack-list').innerHTML = '<div class="loading">No active connections on this host.</div>';
    return;
  }
  // GeoIP source-flag enrichment (v1.0.13). Same batch lookup the Events
  // tab uses: resolve every unique source IP through /api/geo/lookup and
  // prefix the Source cell with a country flag. Degrades silently — a
  // broken /api/geo never breaks the connections table.
  let countryByIP = {};
  {
    const uniq = [...new Set(d.map(c => c.src_ip).filter(Boolean))];
    if (uniq.length > 0) {
      try {
        const got = await api('/geo/lookup?ips=' + uniq.map(encodeURIComponent).join(','));
        if (got && typeof got === 'object' && !Array.isArray(got)) countryByIP = got;
      } catch (_) { /* silent — flags are best-effort */ }
    }
  }
  const stateBadge = st => {
    if (!st) return '<span class="ct-state ct-state-none">&mdash;</span>';
    const cls = {
      ESTABLISHED: 'ct-state-est',
      TIME_WAIT:   'ct-state-tw',
      CLOSE_WAIT:  'ct-state-cw',
      SYN_SENT:    'ct-state-syn',
      SYN_RECV:    'ct-state-syn',
    }[st] || 'ct-state-other';
    return `<span class="ct-state ${cls}">${esc(st)}</span>`;
  };
  const rows = d.map(c => {
    const sport = c.src_port ? ':' + c.src_port : '';
    const dport = c.dst_port ? ':' + c.dst_port : '';
    const cc = countryByIP[c.src_ip];
    const flag = cc ? flagFor(cc) + ' ' : '';
    return `<tr>
      <td>${esc((c.protocol || '').toUpperCase())}</td>
      <td>${stateBadge(c.state)}</td>
      <td class="mono">${flag}${esc(c.src_ip)}${esc(sport)}</td>
      <td class="mono">${esc(c.dst_ip)}${esc(dport)}</td>
      <td class="mono">${c.age_sec || 0}s</td>
    </tr>`;
  }).join('');
  $('#conntrack-list').innerHTML = `<table class="tbl">
    <thead><tr><th>Proto</th><th>State</th><th>Source</th><th>Destination</th><th>Expires in</th></tr></thead>
    <tbody>${rows}</tbody></table>`;
}

/* ---------- versions ---------- */
async function loadVersions() {
  const raw = await api('/versions');
  const d = Array.isArray(raw) ? raw : [];
  // Self-update check: pull the cached status (the daemon polls weekly,
  // this just reads its in-memory snapshot). Render a non-blocking
  // "vX available" banner at the top of the tab when an upgrade exists.
  // A disabled checker or any network error returns a Status with no
  // Latest set — the banner is then silently hidden.
  let updateBanner = '';
  try {
    const u = await api('/update');
    if (u && u.available && u.latest) {
      const notes = u.notes ? ` &mdash; ${esc(u.notes)}` : '';
      updateBanner = `<div class="upd-banner">
        <span class="upd-pill">Update available: v${esc(u.latest)}</span>
        <span class="upd-cur">current: v${esc(u.current)}${notes}</span>
      </div>`;
    }
  } catch (_) { /* silent — badge is best-effort */ }
  $('#versions-list').innerHTML = updateBanner + d.map(c => {
    const lvl = { ok: 'lvl-ok', warn: 'lvl-warn', crit: 'lvl-crit' }[c.level] || 'lvl-ok';
    return `<div class="vrow ${lvl}">
      <div class="vmain"><span class="vname">${esc(c.name)}</span><span class="vver mono">${esc(c.version)}</span></div>
      <p class="vnote">${esc(c.note)}</p>
    </div>`;
  }).join('') || '<div class="loading">No data.</div>';
}

/* ---------- init ---------- */
// runTab isolates one tab's load behind its own try/catch so a throw in
// one renderer cannot stop the rest of the chain from running — the
// pre-v0.5.1 single try/catch in refreshAll() meant a single faulty load
// left every subsequent tab stuck on "Loading…" without surfacing the
// error anywhere visible. console.error makes the throw inspectable
// in DevTools while setStatus tells the user which tab fell over.
async function runTab(name, fn) {
  try {
    await fn();
  } catch (e) {
    console.error('[zfw] tab "' + name + '" failed:', e);
    if (e.status === 401) setStatus('Session expired — see the notice above.', 'err');
    else setStatus('Error in ' + name + ': ' + e.message, 'err');
  }
}

async function refreshAll() {
  setStatus('Loading…');
  // Don't reload rules over unsaved edits — loadRules replaces the
  // local rule set with the server copy and clears the dirty flag,
  // silently wiping pending changes on a Refresh click.
  const tabs = [
    ['firewall',  loadFirewall],
    ['rules',     rulesDirty ? null : loadRules],
    ['exposure',  loadExposure],
    ['apps',      loadApps],
    ['events',    loadEvents],
    ['conntrack', loadConntrack],
    ['audit',     loadAudit],
    ['versions',  loadVersions],
  ];
  for (const [name, fn] of tabs) {
    if (!fn) continue;
    await runTab(name, fn);
    // An expired session fails every tab the same way; stop after the
    // first 401 instead of sending seven more doomed requests.
    if (sessionExpired) return;
  }
  if (($('#status').textContent || '') === 'Loading…') setStatus('');
}

// Verbose-logging toggle (v1.0.13): flips the daemon's slog level at
// runtime via /api/debug so an operator can surface the diagnostic logs
// (e.g. why the Events tab is empty) without restarting the service.
const debugToggle = $('#debug-toggle');
if (debugToggle) {
  api('/debug').then(d => { debugToggle.checked = !!(d && d.debug); }).catch(() => {});
  debugToggle.addEventListener('change', async () => {
    try {
      await api('/debug', { method: 'POST', body: JSON.stringify({ enabled: debugToggle.checked }) });
      setStatus('Verbose logging ' + (debugToggle.checked ? 'on' : 'off'), 'ok');
    } catch (e) {
      debugToggle.checked = !debugToggle.checked; // revert on failure
      setStatus('Debug toggle failed: ' + e.message, 'err');
    }
  });
}

$('#refresh-btn').addEventListener('click', refreshAll);
refreshAll();
