/*! Device Desk | (c) 2026 Daniel S. Cahill <Christ.fitness23@gmail.com> | MIT License */
'use strict';
(() => {
/* ================= helpers ================= */
const $ = id => document.getElementById(id);
// el(): builds DOM nodes. Text is always set as text, never as HTML, so no
// value from the server or a scan can ever run as code (no XSS).
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k === 'text') n.textContent = v;
    else n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(9)) if (c != null && c !== false) n.append(c instanceof Node ? c : String(c));
  return n;
}
const clear = (n, ...kids) => { n.replaceChildren(...kids.flat(9).filter(k => k != null && k !== false)); return n; };
const key = s => String(s || '').trim().toUpperCase().replace(/[\s\-_]/g, '');
const pad = n => String(n).padStart(2, '0');
const fmtT = t => { if (!t) return ''; const d = new Date(t); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`; };
const fmtShort = t => { const d = new Date(t), n = new Date(); const hm = d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  return d.toDateString() === n.toDateString() ? hm : d.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ', ' + hm; };
const dur = ms => { ms = Math.max(0, ms); const m = Math.floor(ms / 6e4), h = Math.floor(m / 60), d = Math.floor(h / 24);
  return d ? `${d}d ${h % 24}h` : h ? `${h}h ${m % 60}m` : `${m}m`; };
const ago = t => t ? dur(Date.now() - t) + ' ago' : 'never';
const who = (id, name) => name ? `${name} (${id})` : id;
function toast(t) { const n = $('toast'); n.textContent = t; n.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => n.hidden = true, 3200); }
function td(label, ...kids) { return el('td', { 'data-l': label }, ...kids); }
function table(heads, rows, cls) {
  return el('div', { class: 'tbl scrollx' }, el('table', { class: 'stack ' + (cls || '') },
    el('thead', {}, el('tr', {}, heads.map(h => el('th', { class: h.startsWith('#') ? 'num' : '' }, h.replace(/^#/, ''))))),
    el('tbody', {}, rows)));
}

/* ================= API ================= */
let me = null, csrf = '';
class ApiError extends Error { constructor(status, body) { super(body.error || 'Something went wrong.'); this.status = status; this.body = body; } }
async function api(path, body, method) {
  const opt = { method: method || (body !== undefined ? 'POST' : 'GET'), headers: { 'X-Requested-With': 'devicedesk' }, credentials: 'same-origin', cache: 'no-store' };
  if (opt.method !== 'GET') { opt.headers['Content-Type'] = 'application/json'; opt.headers['X-CSRF'] = csrf; opt.body = JSON.stringify(body || {}); }
  let r;
  try { r = await fetch(path, opt); } catch (e) { throw new ApiError(0, { error: 'Can’t reach Device Desk. Check that it’s still running.' }); }
  if (r.status === 204) return null;
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== '/api/login') { showGate('login'); throw new ApiError(401, j); }
  if (r.status === 403 && j.mustChange) { showGate('pw', true); throw new ApiError(403, j); }
  if (!r.ok) throw new ApiError(r.status, j);
  return j;
}

/* ================= state ================= */
let S = { rev: '', types: [], devices: [], people: [], open: [], settings: {} };
let NET = {};
let byDev = {}, typeName = {}, personKey = {}, devByKey = {}, prefixes = new Set();
let pending = {}, pendTimer = null, busy = false, isLocal = false;
const can = r => me && ({ viewer: 1, operator: 2, admin: 3 })[me.role] >= ({ viewer: 1, operator: 2, admin: 3 })[r];
function index() {
  byDev = {}; typeName = {}; personKey = {}; devByKey = {}; prefixes = new Set();
  for (const t of S.types) typeName[t.id] = t.name;
  for (const p of S.people) personKey[key(p.id)] = p;
  for (const d of S.devices) {
    devByKey[key(d.tag)] = d; if (d.serial) devByKey[key(d.serial)] = d;
    const m = key(d.tag).match(/^([A-Z]+)\d/); if (m) prefixes.add(m[1]);
  }
  for (const l of S.open) byDev[l.deviceId] = l;
}
const overMs = () => (S.settings.overdueHours || 12) * 3600e3;
const isOver = l => Date.now() - l.out > overMs();
const openByPerson = pid => S.open.filter(l => key(l.personId) === key(pid));

async function refresh(force) {
  try {
    const j = await api('/api/state' + (force ? '' : '?rev=' + encodeURIComponent(S.rev)));
    if (!j.same) { S = j; S.open = S.open || []; index(); renderAll(); }
    setBanner('');
  } catch (e) { if (e.status === 0) setBanner(e.message); }
}
async function refreshNet() { try { NET = await api('/api/netstatus'); renderCounts(); if (view === 'devices') renderDevices(); } catch (e) {} }
function setBanner(t) { const b = $('banner'); b.textContent = t; b.hidden = !t; }

/* ================= gate: setup / sign-in / password ================= */
let gateMode = '', timers = [];
function showGate(mode, forced) {
  gateMode = mode; timers.forEach(clearInterval); timers = [];
  $('app').hidden = true; $('boot').hidden = true; $('gate').hidden = false;
  for (const f of ['loginForm', 'setupForm', 'pwForm', 'setupRemote']) $(f).hidden = true;
  if (mode === 'login') { $('loginForm').hidden = false; $('lp').value = ''; $('lu').focus(); }
  if (mode === 'setup') { $('setupForm').hidden = false; $('su').focus(); }
  if (mode === 'setupRemote') $('setupRemote').hidden = false;
  if (mode === 'pw') { $('pwForm').hidden = false; $('pwCancel').hidden = !!forced; $('pwWhy').hidden = !forced; ['pc', 'pn', 'pn2'].forEach(i => $(i).value = ''); $('pc').focus(); }
}
function pwHint(pw, user) {
  if (pw.length < 12) return 'Password must be at least 12 characters.';
  const kinds = [/[A-Z]/, /[a-z]/, /[0-9]/, /[^A-Za-z0-9]/].filter(r => r.test(pw)).length;
  if (kinds < 3) return 'Use at least three of: uppercase, lowercase, numbers, symbols.';
  if (user && pw.toLowerCase().includes(user.toLowerCase())) return 'Password can’t contain the username.';
  return '';
}
$('loginForm').addEventListener('submit', async e => {
  e.preventDefault(); $('loginErr').textContent = '';
  const btn = e.submitter; btn.disabled = true;
  try { const j = await api('/api/login', { username: $('lu').value.trim(), password: $('lp').value }); start(j.me); }
  catch (err) { $('loginErr').textContent = err.message; $('lp').value = ''; $('lp').focus(); }
  finally { btn.disabled = false; }
});
$('setupForm').addEventListener('submit', async e => {
  e.preventDefault(); const err = $('setupErr'); err.textContent = '';
  const u = $('su').value.trim(), p = $('sp').value;
  if (p !== $('sp2').value) { err.textContent = 'The passwords don’t match.'; return; }
  const h = pwHint(p, u); if (h) { err.textContent = h; return; }
  try { const j = await api('/api/setup', { username: u, password: p, orgName: $('so').value.trim() }); start(j.me); }
  catch (x) { err.textContent = x.message; }
});
$('pwForm').addEventListener('submit', async e => {
  e.preventDefault(); const err = $('pwErr'); err.textContent = '';
  const n = $('pn').value; if (n !== $('pn2').value) { err.textContent = 'The new passwords don’t match.'; return; }
  const h = pwHint(n, me && me.username); if (h) { err.textContent = h; return; }
  try { const j = await api('/api/password', { current: $('pc').value, new: n }); toast('Password changed. Other sessions were signed out.'); start(j.me); }
  catch (x) { if (x.status !== 401) err.textContent = x.message; }
});
$('pwCancel').onclick = () => { $('gate').hidden = true; $('app').hidden = false; };

function start(m) {
  me = m; csrf = m.csrf;
  if (m.mustChange) { showGate('pw', true); return; }
  $('gate').hidden = true; $('boot').hidden = true; $('app').hidden = false;
  $('who').textContent = `${m.username} · ${m.role}`;
  for (const n of document.querySelectorAll('[data-role]')) n.hidden = !can(n.dataset.role);
  $('scanCard').hidden = !can('operator');
  timers.forEach(clearInterval);
  timers = [setInterval(refresh, 4000), setInterval(refreshNet, 10000), setInterval(() => renderCounts() || (view === 'desk' && renderOut()), 60000)];
  if (isLocal) timers.push(setInterval(() => fetch('/api/keepalive', { method: 'POST', headers: { 'X-Requested-With': 'devicedesk' } }).catch(() => {}), 20000));
  S.rev = ''; refresh(true).then(refreshNet);
  go(view || 'desk');
}
$('logout').onclick = async () => { try { await api('/api/logout', {}); } catch (e) {} me = null; timers.forEach(clearInterval); showGate('login'); };
$('chpw').onclick = () => showGate('pw', false);

/* ================= navigation ================= */
let view = 'desk', sub = 'inv';
function go(v) {
  if (v === 'admin' && !can('admin')) v = 'desk';
  view = v;
  for (const b of $('nav').children) b.classList.toggle('on', b.dataset.view === v);
  for (const s of document.querySelectorAll('.view')) s.classList.toggle('on', s.id === 'v-' + v);
  renderAll();
  if (v === 'desk' && can('operator')) $('scan').focus();
}
$('nav').addEventListener('click', e => { const b = e.target.closest('[data-view]'); if (b) go(b.dataset.view); });
$('subnav').addEventListener('click', e => { const b = e.target.closest('[data-sub]'); if (!b) return; sub = b.dataset.sub;
  for (const x of $('subnav').children) x.classList.toggle('on', x === b);
  for (const x of document.querySelectorAll('.sub')) x.classList.toggle('on', x.id === 'a-' + sub);
  renderAdmin(true); });

function renderAll() {
  $('org').textContent = S.settings.orgName || 'Device Desk'; document.title = S.settings.orgName || 'Device Desk';
  renderCounts();
  if (view === 'desk') renderOut();
  if (view === 'devices') renderDevices();
  if (view === 'history') renderHistory();
  if (view === 'admin') renderAdmin(false);
}
function renderCounts() {
  const active = S.devices.filter(d => d.active);
  const out = active.filter(d => byDev[d.id]).length;
  $('sAvail').textContent = active.length - out; $('sOut').textContent = out;
  $('sOver').textContent = S.open.filter(isOver).length; $('sOverL').textContent = `Out ${S.settings.overdueHours || 12}h+`;
  $('sOff').textContent = active.filter(d => NET[d.id] && !NET[d.id].online).length;
}

/* ================= DESK: scan flow ================= */
function say(kind, title, small, actions) {
  const m = $('msg'); m.className = 'msg ' + kind; m.hidden = false;
  clear(m, title, small ? el('small', {}, small) : null, actions ? el('div', { class: 'row' }, actions) : null);
}
function hush() { $('msg').hidden = true; }
function setPending(p, keep) {
  pending = p; if (!keep) clearTimeout(pendTimer);
  const st = $('step');
  if (p.dev) { clear($('stepTxt'), el('b', {}, p.dev.tag), ' selected. Now scan the ', el('b', {}, 'person ID'), '.'); st.hidden = false; }
  else if (p.pid) { const h = openByPerson(p.pid);
    clear($('stepTxt'), el('b', {}, who(p.pid, p.name)), ' selected. Now scan the ', el('b', {}, 'device'), '.',
      h.length ? el('span', { class: 'muted' }, ` Has: ${h.map(l => l.tag).join(', ')}.`) : null); st.hidden = false; }
  else st.hidden = true;
  if (!keep && (p.dev || p.pid)) pendTimer = setTimeout(() => { setPending({}); say('warn', 'Selection cleared after 90 seconds without a scan.'); }, 90000);
}
const focusScan = () => { const s = $('scan'); s.value = ''; if (view === 'desk') s.focus(); };
function findDevice(raw) { return devByKey[key(raw)] || null; }

function handleScan(raw) {
  raw = raw.trim(); if (!raw) return;
  if (raw.length > 64) { say('err', 'That scan is too long to be a tag or ID.'); return; }
  const dev = findDevice(raw);
  if (dev) {
    if (byDev[dev.id]) { setPending({}); return checkIn(dev); }
    if (!dev.active) { say('err', `${dev.tag} is retired.`, 'An admin can reactivate it in Inventory.'); return; }
    if (pending.pid) return checkOut(dev, pending.pid, pending.name, false);
    setPending({ dev }); hush(); return;
  }
  const k = key(raw), pm = k.match(/^([A-Z]+)\d/);
  if (pm && prefixes.has(pm[1]) && !personKey[k]) { say('err', `No device called “${raw}”.`, 'Check the label, or add it in Admin → Inventory.'); return; }
  const p = personKey[k];
  const pid = p ? p.id : raw, name = p ? p.name : '';
  if (pending.dev) return checkOut(pending.dev, pid, name, false);
  setPending({ pid, name });
  const h = openByPerson(pid);
  if (!p) say('warn', `${raw} isn’t on the people list.`, S.settings.allowUnknown ? 'You can still check out to this ID; you’ll be asked to confirm.' : 'Ask an admin to add them before checking out.');
  else if (h.length) say('in', `${who(pid, name)} has ${h.map(l => l.tag).join(', ')}.`, 'Scan one of those to check it in, or a different device to check one out.');
  else hush();
}
async function checkOut(dev, pid, name, confirm, typedName) {
  if (busy) return; busy = true; setPending({});
  try {
    const l = await api('/api/checkout', { deviceId: dev.id, person: pid, name: typedName || '', confirm });
    say('ok', `✓ ${l.tag} checked out to ${who(l.personId, l.name)}`, `${typeName[l.type] || ''} · ${fmtShort(l.out)}`);
    await refresh(true);
  } catch (e) {
    if (e.body && e.body.needConfirm) {
      const nameIn = e.body.known ? null : el('input', { placeholder: 'Their name (optional)', maxlength: '80', 'aria-label': 'Name' });
      const yes = el('button', { class: 'pri', type: 'button', onclick: () => checkOut(dev, pid, name, true, nameIn ? nameIn.value.trim() : '') }, 'Check out anyway');
      say('warn', `Check out ${dev.tag} to ${pid}?`, e.body.reasons.join(' '), [nameIn, yes, el('button', { type: 'button', onclick: () => { say('in', 'Cancelled. Nothing was checked out.'); focusScan(); } }, 'Cancel')]);
      busy = false; (nameIn || yes).focus(); return;
    }
    if (e.body && e.body.refresh) await refresh(true);
    if (e.status !== 401) say('err', 'Couldn’t check out.', e.message);
  } finally { if (busy) { busy = false; focusScan(); } }
}
async function checkIn(dev) {
  if (busy) return; busy = true;
  try {
    const l = await api('/api/checkin', { deviceId: dev.id });
    say('in', `↩ ${l.tag} checked back in`, `It was with ${who(l.personId, l.name)} for ${dur(l.in - l.out)}.`);
    await refresh(true);
  } catch (e) { if (e.body && e.body.refresh) await refresh(true); if (e.status !== 401) say('err', 'Couldn’t check in.', e.message); }
  finally { busy = false; focusScan(); }
}
$('scanForm').addEventListener('submit', e => { e.preventDefault(); const v = $('scan').value; $('scan').value = ''; handleScan(v); });
$('scanClear').onclick = $('stepX').onclick = () => { setPending({}); hush(); focusScan(); };
document.addEventListener('keydown', e => { if (e.key === 'Escape' && view === 'desk' && !$('dlg').open) { setPending({}); hush(); focusScan(); } });

function renderOut() {
  const box = $('outList');
  $('outNote').textContent = S.open.length ? `${S.open.length} device${S.open.length === 1 ? '' : 's'}, oldest first` : '';
  if (!S.open.length) { clear(box, el('div', { class: 'empty' }, 'Everything is checked in.')); return; }
  const rows = [...S.open].sort((a, b) => a.out - b.out).map(l => el('tr', { class: isOver(l) ? 'over' : '' },
    td('Device', devLink(l.deviceId, l.tag)), td('Type', typeName[l.type] || ''),
    td('Person', l.name || el('span', { class: 'muted' }, 'Not on list')), td('ID', el('span', { class: 'mono' }, l.personId)),
    td('Since', fmtShort(l.out)), el('td', { class: 'num', 'data-l': 'Time out' }, dur(Date.now() - l.out)),
    el('td', { class: 'act' }, can('operator') ? el('button', { class: 'sm', onclick: () => checkIn(byId(l.deviceId) || { id: l.deviceId }) }, 'Check in') : null)));
  clear(box, table(['Device', 'Type', 'Person', 'ID', 'Since', '#Time out', ''], rows));
}
const byId = id => S.devices.find(d => d.id === id);
function devLink(id, tag) { return el('a', { class: 'tag', href: '#', onclick: e => { e.preventDefault(); openDevice(id); } }, tag); }

/* ================= DEVICES ================= */
function netCell(d) {
  if (!d.ip) return el('span', { class: 'muted' }, 'No IP');
  const n = NET[d.id];
  if (!n) return el('span', { class: 'net' }, el('span', { class: 'dot' }), el('span', { class: 'muted' }, S.settings.monitorOn ? 'Checking…' : 'Not monitored'));
  return el('span', { class: 'net' }, el('span', { class: 'dot ' + (n.online ? 'on' : 'off') }),
    n.online ? `Online${n.rtt >= 0 ? ' · ' + n.rtt + ' ms' : ''}` : n.lastSeen ? `Offline · last seen ${ago(n.lastSeen)}` : 'Offline · not seen yet');
}
function statusPill(d) {
  const l = byDev[d.id];
  if (!d.active) return el('span', { class: 'pill' }, 'Retired');
  if (l) return el('span', { class: 'pill ' + (isOver(l) ? 'amber' : 'blue') }, `Out · ${l.personId}`);
  return el('span', { class: 'pill green' }, 'Available');
}
function fillTypeSelect(sel, withAll, val) {
  clear(sel, withAll ? el('option', { value: '' }, 'All types') : null, S.types.map(t => el('option', { value: t.id }, t.name)));
  sel.value = val || '';
}
function renderDevices() {
  if (document.activeElement !== $('dType')) fillTypeSelect($('dType'), true, $('dType').value);
  const q = $('dq').value.trim().toLowerCase(), t = $('dType').value, st = $('dStat').value;
  const list = S.devices.filter(d => {
    const l = byDev[d.id], n = NET[d.id];
    if (t && d.type !== t) return false;
    if (st === 'avail' && (l || !d.active)) return false;
    if (st === 'out' && !l) return false;
    if (st === 'over' && !(l && isOver(l))) return false;
    if (st === 'online' && !(n && n.online)) return false;
    if (st === 'offline' && !(n && !n.online)) return false;
    if (st === 'retired' && d.active) return false;
    if (q && ![d.tag, d.serial, d.ip, d.notes, l && l.personId, l && l.name].some(x => String(x || '').toLowerCase().includes(q))) return false;
    return true;
  }).sort((a, b) => a.tag.localeCompare(b.tag, undefined, { numeric: true }));
  if (!S.devices.length) { clear($('devList'), el('div', { class: 'empty' }, can('admin') ? 'No devices yet. Add them in Admin → Inventory, or load demo data there.' : 'No devices yet.')); return; }
  if (!list.length) { clear($('devList'), el('div', { class: 'empty' }, 'No devices match.')); return; }
  clear($('devList'), table(['Device', 'Type', 'Status', 'Serial', 'IP address', 'Network', ''], list.map(d => el('tr', {},
    td('Device', devLink(d.id, d.tag)), td('Type', typeName[d.type] || d.type), td('Status', statusPill(d)),
    td('Serial', el('span', { class: 'mono' }, d.serial || '')), td('IP', el('span', { class: 'mono' }, d.ip || '')), td('Network', netCell(d)),
    el('td', { class: 'act' }, el('button', { class: 'sm', onclick: () => openDevice(d.id) }, 'Open'))))),
    el('p', { class: 'note' }, `${list.length} of ${S.devices.length} devices. Network status updates every ${S.settings.monitorSeconds || 60} seconds${S.settings.monitorOn ? '' : ' (monitoring is off)'}.`));
}
['dq', 'dType', 'dStat'].forEach(i => $(i).addEventListener('input', renderDevices));

/* ---------- device panel: details, network tools, remote actions ---------- */
function dialog(title, sub, body, foot) {
  const d = $('dlg');
  clear($('dlgBody'), el('div', { class: 'dh' }, el('div', {}, el('h2', {}, title), sub ? el('div', { class: 'muted' }, sub) : null),
    el('button', { class: 'ghost sm', 'aria-label': 'Close', onclick: () => d.close() }, '✕')),
    el('div', { class: 'db' }, body), foot ? el('div', { class: 'df' }, foot) : null);
  if (!d.open) d.showModal();
}
$('dlg').addEventListener('close', () => { if (view === 'desk') focusScan(); });

function openDevice(id) {
  const d = byId(id); if (!d) { toast('That device was removed.'); return; }
  const l = byDev[d.id], n = NET[d.id];
  const netOut = el('div', {}), remoteOut = el('div', {});
  const netBox = el('div', { class: 'box' }, el('h3', {}, 'Network'),
    el('dl', { class: 'kv' }, el('dt', {}, 'IP address'), el('dd', { class: 'mono' }, d.ip || 'Not set'),
      el('dt', {}, 'Status'), el('dd', {}, netCell(d)),
      el('dt', {}, 'Last check'), el('dd', {}, n ? ago(n.checked) : '—')));
  if (d.ip && can('operator')) {
    const portsIn = el('input', { value: '22, 80, 443, 5555, 9100', 'aria-label': 'Ports to check', class: 'mono' });
    const pingBtn = el('button', { class: 'sm', onclick: async () => { pingBtn.disabled = true; clear(netOut, el('p', { class: 'muted' }, 'Pinging…'));
      try { const r = await api('/api/net/ping', { deviceId: d.id }); NET[d.id] = r; clear(netOut, el('p', {}, el('span', { class: 'net' }, el('span', { class: 'dot ' + (r.online ? 'on' : 'off') }), r.online ? `Replied${r.rtt >= 0 ? ' in ' + r.rtt + ' ms' : ''}.` : 'No reply.'))); renderCounts(); }
      catch (e) { clear(netOut, el('p', { class: 'err' }, e.message)); } finally { pingBtn.disabled = false; } } }, 'Ping now');
    const portBtn = el('button', { class: 'sm', onclick: async () => {
      const ports = portsIn.value.split(/[\s,]+/).filter(Boolean).map(Number);
      if (ports.some(p => !Number.isInteger(p))) { clear(netOut, el('p', { class: 'err' }, 'Ports must be numbers, separated by commas.')); return; }
      portBtn.disabled = true; clear(netOut, el('p', { class: 'muted' }, 'Checking ports…'));
      try { const r = await api('/api/net/ports', { deviceId: d.id, ports });
        clear(netOut, el('div', { class: 'ports' }, r.map(p => el('span', { class: 'pill ' + (p.open ? 'green' : '') }, `${p.port}${p.note ? ' ' + p.note : ''}: ${p.open ? 'open' : 'closed'}`)))); }
      catch (e) { clear(netOut, el('p', { class: 'err' }, e.message)); } finally { portBtn.disabled = false; } } }, 'Check ports');
    netBox.append(el('div', { class: 'row' }, pingBtn,
      el('a', { class: 'btn sm', href: 'https://' + (d.ip.includes(':') ? '[' + d.ip + ']' : d.ip), target: '_blank', rel: 'noopener noreferrer' }, 'Open https://'),
      el('a', { class: 'btn sm', href: 'http://' + (d.ip.includes(':') ? '[' + d.ip + ']' : d.ip), target: '_blank', rel: 'noopener noreferrer' }, 'Open http://')),
      el('label', {}, 'Ports to check', el('div', { class: 'row' }, portsIn, portBtn)), netOut);
  }
  let remoteBox = null;
  if (can('admin')) {
    const mode = S.settings.mdmMode;
    remoteBox = el('div', { class: 'box' }, el('h3', {}, 'Remote actions'),
      mode === 'off' ? el('p', { class: 'muted' }, 'Off. Connect a device-management system (MDM) in Admin → Settings to lock, wipe, restart or locate devices.')
        : el('p', { class: 'muted' }, mode === 'simulated' ? 'Simulated mode: actions are logged but no device is contacted.' : 'Actions are sent to your MDM, which carries them out.'));
    if (mode !== 'off') {
      const acts = [['locate', 'Locate / sound'], ['lock', 'Lock'], ['reboot', 'Restart'], ['wipe', 'Wipe']];
      remoteBox.append(el('div', { class: 'row' }, acts.map(([a, label]) => el('button', { class: 'sm' + (a === 'wipe' ? ' danger' : ''), onclick: () => remoteForm(d, a, label, remoteOut) }, label))), remoteOut);
    }
  }
  const status = !d.active ? 'Retired' : l ? `Checked out to ${who(l.personId, l.name)} since ${fmtShort(l.out)} (${dur(Date.now() - l.out)})` : 'Available';
  const body = [el('dl', { class: 'kv' }, el('dt', {}, 'Status'), el('dd', {}, status), el('dt', {}, 'Type'), el('dd', {}, typeName[d.type] || d.type),
    el('dt', {}, 'Serial'), el('dd', { class: 'mono' }, d.serial || '—'), d.notes ? [el('dt', {}, 'Notes'), el('dd', {}, d.notes)] : null), netBox, remoteBox];
  const foot = [];
  if (can('operator') && l) foot.push(el('button', { class: 'pri', onclick: () => { $('dlg').close(); checkIn(d); } }, 'Check in'));
  if (can('operator') && !l && d.active) foot.push(el('button', { class: 'pri', onclick: () => { $('dlg').close(); go('desk'); setPending({ dev: d }); hush(); focusScan(); } }, 'Check out…'));
  if (can('admin')) foot.push(el('button', { onclick: () => deviceForm(d) }, 'Edit'));
  dialog(d.tag, typeName[d.type] || '', body, foot);
}
function remoteForm(d, action, label, out) {
  const needPw = action !== 'locate';
  const pw = needPw ? el('input', { type: 'password', autocomplete: 'current-password', 'aria-label': 'Your password', placeholder: 'Your password' }) : null;
  const tag = action === 'wipe' ? el('input', { 'aria-label': 'Type the device tag', placeholder: `Type ${d.tag} to confirm` }) : null;
  const go = el('button', { class: action === 'wipe' ? 'danger sm' : 'pri sm', onclick: async () => {
    go.disabled = true;
    try { const r = await api('/api/remote', { deviceId: d.id, action, password: pw ? pw.value : '', confirmTag: tag ? tag.value : '' });
      clear(out, el('p', {}, el('span', { class: 'pill ' + (r.simulated ? 'amber' : 'green') }, r.simulated ? 'Simulated' : 'Sent'), ' ', `${label}: ${r.message}`)); }
    catch (e) { clear(out, el('p', { class: 'err' }, e.message)); }
  } }, `${label} ${d.tag}`);
  clear(out, el('div', { class: 'confirmbox' },
    el('p', {}, action === 'wipe' ? el('b', {}, `This erases everything on ${d.tag}. It can’t be undone.`) : `${label} ${d.tag}?`),
    needPw ? el('label', {}, 'Confirm with your password', pw) : null, tag ? el('label', {}, 'Device tag', tag) : null,
    el('div', { class: 'row' }, go, el('button', { class: 'sm', onclick: () => clear(out) }, 'Cancel'))));
  (pw || go).focus();
}

/* ================= HISTORY ================= */
let histT = null;
function renderHistory() { clearTimeout(histT); histT = setTimeout(loadHistory, 150); }
async function loadHistory() {
  try {
    const j = await api('/api/history?q=' + encodeURIComponent($('hq').value.trim()));
    if (!j.rows.length) { clear($('histList'), el('div', { class: 'empty' }, $('hq').value ? 'No matches.' : 'No check-outs yet.')); return; }
    clear($('histList'), table(['Device', 'Type', 'Person', 'ID', 'Checked out', 'Checked in', '#Time out', 'By'], j.rows.map(l => el('tr', {},
      td('Device', devLink(l.deviceId, l.tag)), td('Type', typeName[l.type] || ''), td('Person', l.name || el('span', { class: 'muted' }, 'Not on list')),
      td('ID', el('span', { class: 'mono' }, l.personId)), el('td', { class: 'nw', 'data-l': 'Out' }, fmtT(l.out)),
      el('td', { class: 'nw', 'data-l': 'In' }, l.open ? el('span', { class: 'pill blue' }, 'Still out') : fmtT(l.in)),
      el('td', { class: 'num', 'data-l': 'Time out' }, dur((l.open ? Date.now() : l.in) - l.out)),
      td('By', [l.outBy, l.inBy].filter((x, i, a) => x && a.indexOf(x) === i).join(' / '))))),
      j.total > j.rows.length ? el('p', { class: 'note' }, `Showing the newest ${j.rows.length} of ${j.total}. Export CSV for all of them.`) : null);
  } catch (e) { if (e.status !== 401) clear($('histList'), el('div', { class: 'empty' }, e.message)); }
}
$('hq').addEventListener('input', renderHistory);

/* ================= ADMIN ================= */
let adminRendered = '';
function renderAdmin(force) {
  // forms keep what's typed: only redraw a tab when asked or when it's a pure list
  if (!force && ['settings', 'types'].includes(sub) && adminRendered === sub) return;
  adminRendered = sub;
  ({ inv: renderInv, people: renderPeople, types: renderTypes, users: renderUsers, settings: renderSettings, audit: renderAudit })[sub]();
}
const err = () => el('p', { class: 'err', role: 'alert' });

/* ---- inventory ---- */
function renderInv() {
  const box = $('a-inv');
  const list = [...S.devices].sort((a, b) => a.tag.localeCompare(b.tag, undefined, { numeric: true }));
  clear(box,
    el('div', { class: 'tools' }, el('button', { class: 'pri', onclick: () => deviceForm(null) }, '+ Add device'),
      el('button', { onclick: () => importForm('devices') }, 'Import CSV'),
      !S.devices.length && !S.people.length ? el('button', { onclick: loadDemo }, 'Load demo data') : null),
    list.length ? table(['Tag', 'Type', 'Serial', 'IP address', 'Notes', 'State', ''], list.map(d => el('tr', {},
      td('Tag', el('span', { class: 'tag' }, d.tag)), td('Type', typeName[d.type] || d.type), td('Serial', el('span', { class: 'mono' }, d.serial)),
      td('IP', el('span', { class: 'mono' }, d.ip)), td('Notes', d.notes), td('State', d.active ? 'Active' : el('span', { class: 'pill' }, 'Retired')),
      el('td', { class: 'act' }, el('button', { class: 'sm', onclick: () => deviceForm(d) }, 'Edit'))))) : el('div', { class: 'empty' }, 'No devices yet.'));
}
async function loadDemo() {
  try { await api('/api/sample', {}); toast('Demo data added: 44 devices and 40 people. All of it is made up.'); await refresh(true); renderAdmin(true); }
  catch (e) { toast(e.message); }
}
function deviceForm(d) {
  const isNew = !d; d = d || { id: '', tag: '', type: S.types[0] ? S.types[0].id : '', serial: '', ip: '', notes: '', active: true };
  const f = { tag: el('input', { value: d.tag, maxlength: '32', required: true }), type: el('select', {}), serial: el('input', { value: d.serial, maxlength: '64' }),
    ip: el('input', { value: d.ip, maxlength: '45', placeholder: 'e.g. 10.0.20.15', class: 'mono' }), notes: el('input', { value: d.notes, maxlength: '200' }),
    active: el('input', { type: 'checkbox', checked: d.active }) };
  fillTypeSelect(f.type, false, d.type);
  const e = err();
  const save = el('button', { class: 'pri', onclick: async () => {
    try { await api('/api/devices/save', { id: d.id, tag: f.tag.value, type: f.type.value, serial: f.serial.value, ip: f.ip.value, notes: f.notes.value, active: f.active.checked });
      $('dlg').close(); toast('Saved.'); await refresh(true); renderAdmin(true); } catch (x) { e.textContent = x.message; } } }, 'Save');
  const del = !isNew ? el('button', { class: 'danger', onclick: async () => {
    if (del.dataset.sure !== '1') { del.dataset.sure = '1'; del.textContent = 'Click again to delete'; return; }
    try { await api('/api/devices/delete', { id: d.id }); $('dlg').close(); toast(`${d.tag} deleted.`); await refresh(true); renderAdmin(true); } catch (x) { e.textContent = x.message; } } }, 'Delete') : null;
  dialog(isNew ? 'Add device' : 'Edit ' + d.tag, null, [el('div', { class: 'grid2' },
    el('label', {}, 'Asset tag', f.tag), el('label', {}, 'Type', f.type), el('label', {}, 'Serial number', f.serial), el('label', {}, 'IP address', f.ip)),
    el('label', {}, 'Notes', f.notes), el('label', { class: 'chk' }, f.active, 'Active (uncheck to retire it)'), e], [del, el('button', { onclick: () => $('dlg').close() }, 'Cancel'), save]);
  f.tag.focus();
}
function importForm(kind) {
  const isDev = kind === 'devices';
  const ta = el('textarea', { placeholder: isDev ? 'tag,type,serial,ip,notes\nSCN-001,Handheld scanner,SN123,10.0.20.15,' : 'id,name,group\nemp1001,Jordan Lee,Receiving' });
  const file = el('input', { type: 'file', accept: '.csv,text/csv', onchange: async () => { if (file.files[0]) ta.value = await file.files[0].text(); } });
  const replace = isDev ? null : el('input', { type: 'checkbox' });
  const e = err(), out = el('div', {});
  const go = el('button', { class: 'pri', onclick: async () => {
    e.textContent = ''; go.disabled = true;
    try { const r = await api(isDev ? '/api/devices/import' : '/api/people/import', isDev ? { csv: ta.value } : { csv: ta.value, replace: replace.checked });
      clear(out, el('p', {}, `${r.added} added, ${r.updated} updated${r.retired ? `, ${r.retired} marked inactive` : ''}.`),
        r.problems.length ? el('ul', { class: 'err' }, r.problems.slice(0, 50).map(p => el('li', {}, p))) : null);
      await refresh(true); renderAdmin(true);
    } catch (x) { e.textContent = x.message; } finally { go.disabled = false; } } }, 'Import');
  dialog(isDev ? 'Import devices' : 'Import people', 'From a CSV file with a header row', [
    el('p', { class: 'muted' }, isDev ? 'Columns: tag and type are required; serial, ip and notes are optional. Type can be the type name. Existing tags are updated.' : 'Columns: id is required; name and group are optional. Existing IDs are updated.'),
    el('label', {}, 'CSV file', file), el('label', {}, 'Or paste here', ta),
    replace ? el('label', { class: 'chk' }, replace, 'Mark people who aren’t in this file as inactive') : null, e, out],
    [el('button', { onclick: () => $('dlg').close() }, 'Close'), go]);
}

/* ---- people ---- */
let peopleQ = '';
function renderPeople() {
  const box = $('a-people');
  const q = el('input', { type: 'search', placeholder: 'Search people', value: peopleQ, 'aria-label': 'Search people',
    oninput: () => { peopleQ = q.value; drawList(); } });
  const listBox = el('div', {});
  function drawList() {
    const s = peopleQ.trim().toLowerCase();
    const list = S.people.filter(p => !s || [p.id, p.name, p.group].some(x => String(x || '').toLowerCase().includes(s)))
      .sort((a, b) => a.id.localeCompare(b.id, undefined, { numeric: true }));
    clear(listBox, list.length ? [table(['ID', 'Name', 'Group', 'State', 'Has now', ''], list.slice(0, 500).map(p => el('tr', {},
      td('ID', el('span', { class: 'mono' }, p.id)), td('Name', p.name), td('Group', p.group), td('State', p.active ? 'Active' : el('span', { class: 'pill' }, 'Inactive')),
      td('Has', openByPerson(p.id).map(l => l.tag).join(', ')), el('td', { class: 'act' }, el('button', { class: 'sm', onclick: () => personForm(p) }, 'Edit'))))),
      list.length > 500 ? el('p', { class: 'note' }, `Showing 500 of ${list.length}. Search to narrow it down.`) : null]
      : el('div', { class: 'empty' }, S.people.length ? 'No matches.' : 'No people yet. Add them one by one or import a CSV.'));
  }
  clear(box, el('div', { class: 'tools' }, q, el('button', { class: 'pri', onclick: () => personForm(null) }, '+ Add person'),
    el('button', { onclick: () => importForm('people') }, 'Import CSV')), listBox);
  drawList();
}
function personForm(p) {
  const isNew = !p; p = p || { id: '', name: '', group: '', active: true };
  const f = { id: el('input', { value: p.id, maxlength: '40' }), name: el('input', { value: p.name, maxlength: '80' }), group: el('input', { value: p.group, maxlength: '40' }), active: el('input', { type: 'checkbox', checked: p.active }) };
  const e = err();
  const save = el('button', { class: 'pri', onclick: async () => {
    try { await api('/api/people/save', { orig: isNew ? '' : p.id, person: { id: f.id.value, name: f.name.value, group: f.group.value, active: f.active.checked } });
      $('dlg').close(); toast('Saved.'); await refresh(true); renderAdmin(true); } catch (x) { e.textContent = x.message; } } }, 'Save');
  const del = !isNew ? el('button', { class: 'danger', onclick: async () => {
    if (del.dataset.sure !== '1') { del.dataset.sure = '1'; del.textContent = 'Click again to delete'; return; }
    try { await api('/api/people/delete', { id: p.id }); $('dlg').close(); toast('Deleted. Their history is kept.'); await refresh(true); renderAdmin(true); } catch (x) { e.textContent = x.message; } } }, 'Delete') : null;
  dialog(isNew ? 'Add person' : 'Edit ' + p.id, null, [el('div', { class: 'grid2' }, el('label', {}, 'ID (what they scan)', f.id), el('label', {}, 'Name', f.name)),
    el('label', {}, 'Group or team', f.group), el('label', { class: 'chk' }, f.active, 'Active'), e], [del, el('button', { onclick: () => $('dlg').close() }, 'Cancel'), save]);
  f.id.focus();
}

/* ---- device types ---- */
function renderTypes() {
  const box = $('a-types');
  const rows = S.types.map(t => ({ id: t.id, input: el('input', { value: t.name, maxlength: '40', 'aria-label': 'Type name' }) }));
  const list = el('div', {}), e = err();
  const draw = () => clear(list, rows.map((r, i) => el('div', { class: 'row', 'data-i': i },
    r.input, el('span', { class: 'muted' }, `${S.devices.filter(d => d.type === r.id).length} devices`),
    el('button', { class: 'sm', onclick: () => { rows.splice(i, 1); draw(); } }, 'Remove'))));
  draw();
  clear(box, el('div', { class: 'card' }, el('h2', {}, 'Device types'),
    el('p', { class: 'muted' }, 'Add one for each kind of device you lend out. A type that devices still use can’t be removed.'),
    list, el('div', { class: 'row' }, el('button', { onclick: () => { rows.push({ id: '', input: el('input', { maxlength: '40', placeholder: 'New type', 'aria-label': 'Type name' }) }); draw(); rows[rows.length - 1].input.focus(); } }, '+ Add type'),
      el('button', { class: 'pri', onclick: async () => { e.textContent = '';
        try { await api('/api/types/save', { types: rows.map(r => ({ id: r.id, name: r.input.value })) }); toast('Device types saved.'); await refresh(true); renderAdmin(true); }
        catch (x) { e.textContent = x.message; } } }, 'Save types')), e));
  for (const r of list.querySelectorAll('.row')) r.style.marginBottom = '8px';
}

/* ---- accounts ---- */
async function renderUsers() {
  const box = $('a-users');
  try {
    const users = await api('/api/users');
    clear(box, el('div', { class: 'tools' }, el('button', { class: 'pri', onclick: () => userForm(null) }, '+ Add account')),
      table(['Username', 'Role', 'State', 'Password set', ''], users.map(u => el('tr', {},
        td('User', el('b', {}, u.username), u.username === me.username ? el('span', { class: 'muted' }, ' (you)') : null),
        td('Role', u.role[0].toUpperCase() + u.role.slice(1)),
        td('State', u.disabled ? el('span', { class: 'pill red' }, 'Disabled') : u.mustChange ? el('span', { class: 'pill amber' }, 'Must change password') : el('span', { class: 'pill green' }, 'Active')),
        td('Password', fmtT(u.pwChanged)), el('td', { class: 'act' }, el('button', { class: 'sm', onclick: () => userForm(u) }, 'Edit'))))),
      el('p', { class: 'note' }, 'Admin: everything. Operator: check in/out and network checks. Viewer: can only look.'));
  } catch (e) { if (e.status !== 401) clear(box, el('div', { class: 'empty' }, e.message)); }
}
function userForm(u) {
  const isNew = !u; u = u || { username: '', role: 'operator', disabled: false };
  const self = !isNew && u.username === me.username;
  const name = el('input', { value: u.username, maxlength: '32', disabled: !isNew, autocomplete: 'off' });
  const role = el('select', { disabled: self }, ['admin', 'operator', 'viewer'].map(r => el('option', { value: r }, r[0].toUpperCase() + r.slice(1)))); role.value = u.role;
  const pw = el('input', { type: 'password', autocomplete: 'new-password', maxlength: '256', placeholder: isNew ? '' : 'Leave blank to keep' });
  const dis = el('input', { type: 'checkbox', checked: u.disabled, disabled: self });
  const e = err();
  const save = el('button', { class: 'pri', onclick: async () => {
    e.textContent = '';
    if (pw.value) { const h = pwHint(pw.value, name.value); if (h) { e.textContent = h; return; } }
    try { await api('/api/users/save', { username: name.value.trim(), role: role.value, password: pw.value, new: isNew, disabled: dis.checked });
      $('dlg').close(); toast(isNew ? 'Account created. They’ll choose their own password at first sign-in.' : 'Account updated.'); renderUsers(); }
    catch (x) { e.textContent = x.message; } } }, 'Save');
  const del = !isNew && !self ? el('button', { class: 'danger', onclick: async () => {
    if (del.dataset.sure !== '1') { del.dataset.sure = '1'; del.textContent = 'Click again to delete'; return; }
    try { await api('/api/users/delete', { username: u.username }); $('dlg').close(); toast('Account deleted.'); renderUsers(); } catch (x) { e.textContent = x.message; } } }, 'Delete') : null;
  dialog(isNew ? 'Add account' : 'Edit ' + u.username, self ? 'This is your account. Change your own password with “Password” at the top.' : null, [
    el('div', { class: 'grid2' }, el('label', {}, 'Username', name), el('label', {}, 'Role', role)),
    el('label', {}, isNew ? 'Temporary password' : 'Reset password', pw), el('p', { class: 'hint' }, 'They must choose a new password the first time they sign in with it.'),
    el('label', { class: 'chk' }, dis, 'Disabled (can’t sign in)'), e], [del, el('button', { onclick: () => $('dlg').close() }, 'Cancel'), save]);
  (isNew ? name : role).focus();
}

/* ---- settings ---- */
async function renderSettings() {
  const box = $('a-settings'), s = S.settings;
  let info = {};
  try { info = await api('/api/admininfo'); } catch (e) { if (e.status === 401) return; }
  const num = (v, min, max) => el('input', { type: 'number', value: v, min, max, step: '1' });
  const f = { org: el('input', { value: s.orgName, maxlength: '60' }), over: num(s.overdueHours, 1, 720), mon: el('input', { type: 'checkbox', checked: s.monitorOn }),
    monS: num(s.monitorSeconds, 15, 3600), sess: num(s.sessionMinutes, 5, 720), unk: el('input', { type: 'checkbox', checked: s.allowUnknown }),
    one: el('input', { type: 'checkbox', checked: s.onePerType }), net: el('input', { type: 'checkbox', checked: s.networkAccess, disabled: !info.local && !s.networkAccess }) };
  const e1 = err();
  const saveGeneral = el('button', { class: 'pri', onclick: async () => { e1.textContent = '';
    try { await api('/api/settings', { orgName: f.org.value, overdueHours: +f.over.value, monitorOn: f.mon.checked, monitorSeconds: +f.monS.value, sessionMinutes: +f.sess.value,
      allowUnknown: f.unk.checked, onePerType: f.one.checked, networkAccess: f.net.checked }); toast('Settings saved.'); await refresh(true); setTimeout(() => renderAdmin(true), 400); }
    catch (x) { e1.textContent = x.message; } } }, 'Save settings');

  const mode = { off: el('input', { type: 'radio', name: 'mm', value: 'off' }), simulated: el('input', { type: 'radio', name: 'mm', value: 'simulated' }), webhook: el('input', { type: 'radio', name: 'mm', value: 'webhook' }) };
  (mode[info.mdmMode] || mode.off).checked = true;
  const url = el('input', { value: info.mdmURL || '', placeholder: 'https://mdm.example.com/api/device-desk', maxlength: '500' });
  const tok = el('input', { type: 'password', autocomplete: 'off', placeholder: info.mdmHasToken ? 'A token is saved. Leave blank to keep it.' : 'API token from your MDM', maxlength: '4096' });
  const e2 = err();
  const saveMdm = el('button', { class: 'pri', onclick: async () => { e2.textContent = '';
    const m = Object.keys(mode).find(k => mode[k].checked);
    try { await api('/api/mdm', { mode: m, url: url.value, token: tok.value, keepToken: !tok.value }); tok.value = ''; toast('Remote action settings saved.'); await refresh(true); renderAdmin(true); }
    catch (x) { e2.textContent = x.message; } } }, 'Save remote settings');

  clear(box, el('div', { class: 'settings' },
    el('div', { class: 'card' }, el('h2', {}, 'General'),
      el('div', { class: 'grid2' }, el('label', {}, 'Organization or team name', f.org), el('label', {}, 'Overdue after (hours)', f.over),
        el('label', {}, 'Sign out after inactivity (minutes)', f.sess), el('label', {}, 'Network check every (seconds)', f.monS)),
      el('label', { class: 'chk' }, f.mon, 'Check each device’s IP address automatically (online / offline)'),
      el('label', { class: 'chk' }, f.unk, 'Allow check-out to IDs that aren’t on the people list (asks to confirm)'),
      el('label', { class: 'chk' }, f.one, 'Ask to confirm when someone already has a device of the same type'),
      el('h3', {}, 'Network access'),
      el('label', { class: 'chk' }, f.net, 'Let other PCs on the network use Device Desk (encrypted HTTPS, sign-in required)'),
      !info.local && !s.networkAccess ? el('p', { class: 'hint' }, 'Network access can only be turned on at the PC running Device Desk.') : null,
      s.networkAccess && info.addresses ? el('div', { class: 'box' },
        el('p', {}, 'Other PCs open one of these addresses in Edge or Chrome:'), el('ul', {}, info.addresses.map(a => el('li', { class: 'mono' }, a))),
        el('p', { class: 'hint' }, 'The first visit shows a certificate warning because the certificate was made by this PC. Check that it matches this fingerprint, then continue:'),
        el('p', { class: 'mono' }, info.fingerprint || '—'),
        el('p', { class: 'hint' }, 'While network access is on, Device Desk keeps running after you close this window so other PCs can still use it.')) : null,
      e1, saveGeneral),
    el('div', { class: 'card' }, el('h2', {}, 'Remote actions (lock, wipe, restart, locate)'),
      el('p', { class: 'muted' }, 'Device Desk sends these to your device-management system (MDM), which carries them out. Every action is logged, and lock, restart and wipe need the admin’s password.'),
      el('label', { class: 'chk' }, mode.off, 'Off'),
      el('label', { class: 'chk' }, mode.simulated, 'Simulated, for demos: actions are logged but no device is contacted'),
      el('label', { class: 'chk' }, mode.webhook, 'Send to an MDM webhook'),
      el('div', { class: 'grid2' }, el('label', {}, 'Webhook URL (https)', url), el('label', {}, 'API token', tok)),
      el('p', { class: 'hint' }, 'Device Desk POSTs JSON: { action, device: { tag, type, serial, ip }, requestedBy, requestedAt } with “Authorization: Bearer <token>”. The token is encrypted with Windows DPAPI and never sent back to the browser.'),
      e2, saveMdm),
    el('div', { class: 'card' }, el('h2', {}, 'This PC'),
      el('dl', { class: 'kv' }, el('dt', {}, 'Data folder'), el('dd', { class: 'mono' }, info.dataDir || '')),
      el('p', { class: 'hint' }, 'A backup of the data is saved there every day (the newest 60 are kept).'),
      info.local ? el('div', { class: 'row' }, el('button', { onclick: () => api('/api/openfolder', {}).catch(x => toast(x.message)) }, 'Open data folder'),
        el('button', { class: 'danger', onclick: async function () { if (this.dataset.sure !== '1') { this.dataset.sure = '1'; this.textContent = 'Click again to stop the server'; return; }
          try { await api('/api/shutdown', {}); } catch (x) {} document.body.replaceChildren(el('div', { class: 'boot' }, 'Device Desk has stopped. You can close this window.')); } }, 'Stop Device Desk')) : null)));
}

/* ---- audit ---- */
async function renderAudit() {
  const box = $('a-audit');
  const res = el('span', { class: 'muted' });
  const verify = el('button', { onclick: async () => { try { const r = await api('/api/audit/verify');
    clear(res, r.ok ? el('span', { class: 'pill green' }, `Intact: all ${r.count} entries check out`) : el('span', { class: 'pill red' }, `Tampered: the chain breaks at entry ${r.badLine}`)); } catch (e) { res.textContent = e.message; } } }, 'Verify integrity');
  try {
    const rows = await api('/api/audit');
    clear(box, el('div', { class: 'tools' }, verify, res),
      rows.length ? table(['When', 'User', 'From IP', 'Action', 'Details'], rows.map(a => el('tr', {},
        el('td', { class: 'nw', 'data-l': 'When' }, fmtT(a.t)), td('User', a.user), td('IP', el('span', { class: 'mono' }, a.ip)),
        td('Action', el('span', { class: 'pill ' + (/fail|denied|wipe|delete/.test(a.action) ? 'red' : /remote|user|settings|mdm|network/.test(a.action) ? 'amber' : '') }, a.action)), td('Details', a.detail)))) : el('div', { class: 'empty' }, 'Nothing logged yet.'),
      el('p', { class: 'note' }, 'Showing the newest 500 entries. Each entry is chained to the one before it with SHA-256, so any edit to the log file is detected by “Verify integrity”.'));
  } catch (e) { if (e.status !== 401) clear(box, el('div', { class: 'empty' }, e.message)); }
}

/* ================= boot ================= */
window.addEventListener('pagehide', () => { if (isLocal) fetch('/api/bye', { method: 'POST', keepalive: true, headers: { 'X-Requested-With': 'devicedesk' } }).catch(() => {}); });
(async () => {
  try {
    const st = await (await fetch('/api/status', { cache: 'no-store' })).json();
    isLocal = st.local; $('gateOrg').textContent = st.org || 'Device Desk';
    if (isLocal) fetch('/api/keepalive', { method: 'POST', headers: { 'X-Requested-With': 'devicedesk' } }).catch(() => {});
    if (st.needsSetup) { showGate(isLocal ? 'setup' : 'setupRemote'); return; }
    try { const j = await api('/api/me'); start(j.me); } catch (e) { if (e.status !== 401 && e.status !== 403) showGate('login'); }
  } catch (e) { $('boot').textContent = 'Can’t reach Device Desk. Check that it’s running, then reload.'; }
})();
})();
