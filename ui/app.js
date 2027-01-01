'use strict';
/* FWLNX Manager - UI (vanilla JS, nessuna dipendenza esterna) */

const S = { cfg: null, rev: 0, status: {}, session: null, tab: 'dashboard', page: 'dashboard',
            hits: {}, sel: new Set(), filter: '', unused: false, tick: null };

// ---------------------------------------------------------------- utilita'
const $ = (s, el) => (el || document).querySelector(s);
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (['value', 'checked', 'selected', 'disabled', 'indeterminate'].includes(k)) e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    e.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return e;
}
const fmtNum = n => (n || 0).toLocaleString('it-IT');
function fmtBytes(n) {
  n = n || 0; const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + ' ' + u[i];
}
function fmtUp(s) { const d = Math.floor(s / 86400), hh = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return `${d}g ${hh}h ${m}m`; }

// ---------------------------------------------------------------- icone e componenti visivi
/* Some of the icons below (repeat, layers, code, trash, edit, refresh, download, arrow) come from or are adapted from
   Feather Icons, https://feathericons.com

The MIT License (MIT)

Copyright (c) 2013-2023 Cole Bemis

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
const ICONS = {
  gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M19.1 4.9L17 7M7 17l-2.1 2.1"/>',
  refresh: '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><polyline points="20 4 20 11 13 11"/>',
  dashboard: '<rect x="3" y="3" width="7" height="9"/><rect x="14" y="3" width="7" height="5"/><rect x="14" y="12" width="7" height="9"/><rect x="3" y="16" width="7" height="5"/>',
  monitor: '<polyline points="3 12 7 12 10 4 14 20 17 12 21 12"/>',
  policies: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><polyline points="9 12 11 14 15 10"/>',
  objects: '<path d="M21 8l-9-5-9 5 9 5z"/><path d="M3 8v8l9 5 9-5V8"/>',
  network: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5l-6 5M12 11.5l6 5"/>',
  device: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 0 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 0 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 0 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 0 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  list: '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><circle cx="4" cy="6" r="1"/><circle cx="4" cy="12" r="1"/><circle cx="4" cy="18" r="1"/>',
  swap: '<polyline points="17 1 21 5 17 9"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><polyline points="7 23 3 19 7 15"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/>',
  host: '<rect x="3" y="4" width="18" height="12" rx="2"/><line x1="8" y1="20" x2="16" y2="20"/><line x1="12" y1="16" x2="12" y2="20"/>',
  group: '<circle cx="9" cy="8" r="3"/><circle cx="17" cy="9" r="2.5"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M15 14.5c3 0 6 1.7 6 5.5"/>',
  port: '<rect x="3" y="7" width="18" height="10" rx="2"/><line x1="7" y1="11" x2="7" y2="14"/><line x1="11" y1="11" x2="11" y2="14"/><line x1="15" y1="11" x2="15" y2="14"/>',
  stack: '<polygon points="12 2 2 7 12 12 22 7"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
  zone: '<rect x="3" y="3" width="18" height="18" rx="3" stroke-dasharray="3 3"/><circle cx="12" cy="12" r="3"/>',
  eth: '<rect x="4" y="6" width="16" height="9" rx="1"/><path d="M8 15v3M12 15v3M16 15v3M8 6V3M12 6V3M16 6V3"/>',
  sliders: '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>',
  disk: '<path d="M4 4h13l3 3v13H4z"/><rect x="7" y="4" width="8" height="5"/><rect x="7" y="13" width="10" height="7"/>',
  check: '<path d="M9 12l2 2 4-4"/><circle cx="12" cy="12" r="9"/>',
  code: '<polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.4 3.6-8 8-8s8 3.6 8 8"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/>',
  clock: '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/>',
  plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
  ban: '<circle cx="12" cy="12" r="9"/><line x1="5.6" y1="5.6" x2="18.4" y2="18.4"/>',
  trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14H6L5 6M10 11v6M14 11v6M9 6V3h6v3"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>',
  refresh: '<polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
  arrow: '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
  x: '<line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.5"/><line x1="15.5" y1="15.5" x2="21" y2="21"/>',
  okc: '<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.7 2.7L16 9.5"/>',
  grip: '<circle cx="9" cy="6" r="1.2"/><circle cx="15" cy="6" r="1.2"/><circle cx="9" cy="12" r="1.2"/><circle cx="15" cy="12" r="1.2"/><circle cx="9" cy="18" r="1.2"/><circle cx="15" cy="18" r="1.2"/>',
  minus: '<line x1="5" y1="12" x2="19" y2="12"/>',
  reset: '<circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="1.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>'
};
function icon(n) {
  const sv = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  sv.setAttribute('viewBox', '0 0 24 24'); sv.setAttribute('class', 'ic'); sv.innerHTML = ICONS[n] || '';
  return sv;
}
const hue = s => { let x = 7; for (const c of String(s)) x = (x * 31 + c.charCodeAt(0)) % 360; return x; };
function zoneBadge(n) {
  if (n === 'any') return h('span', { class: 'any' }, 'any');
  return h('span', { class: 'zone' }, n);
}
const lstZ = v => !v || !v.length ? h('span', { class: 'any' }, '-') : v.map(x => h('div', { class: 'item-line' }, zoneBadge(x)));
function svcText(n) {
  const s = S.cfg.services.find(x => x.name === n);
  if (s) return svcDesc(s);
  const g = S.cfg.service_groups.find(x => x.name === n);
  return g ? 'gruppo: ' + g.members.join(', ') : '';
}
function addrText(n) {
  const a = S.cfg.addresses.find(x => x.name === n);
  if (a) return a.value;
  const g = S.cfg.address_groups.find(x => x.name === n);
  return g ? 'gruppo: ' + g.members.join(', ') : '';
}
const lstA = v => !v || !v.length ? h('span', { class: 'any' }, '-') : v.map(x => h('div', { class: 'item-line' }, x === 'any' ? h('span', { class: 'any' }, 'any') : h('span', { class: 'obj addr', title: addrText(x) }, x, addrText(x) && addrText(x) !== x && !addrText(x).startsWith('gruppo') ? h('span', { class: 'muted' }, '  ' + addrText(x)) : null)));
const lstS = v => !v || !v.length ? h('span', { class: 'any' }, '-') : v.map(x => h('div', { class: 'item-line' }, x === 'any' ? h('span', { class: 'any' }, 'any') : h('span', { class: 'obj svc', title: svcText(x) }, svcText(x) && !svcText(x).startsWith('gruppo') ? svcText(x) : x, svcText(x) && x !== svcText(x) && !svcText(x).startsWith('gruppo') ? h('span', { class: 'muted' }, '  ' + x) : null)));
const ACT = { allow: ['PERMETTI', 'Lascia passare'], drop: ['BLOCCA', 'Scarta in silenzio'], reject: ['RIFIUTA', 'Scarta e avvisa il client'] };
const ACTCARD = { allow: 'Allow', drop: 'Drop', reject: 'Reset-client' };
const listWords = (v, none) => (!v || !v.length || v.includes('any')) ? none : v.map(x => (svcText(x) && !svcText(x).startsWith('gruppo') ? svcText(x) : x)).join(', ');
function ruleSentence(r) {
  const act = r.action === 'allow' ? 'Permette' : r.action === 'drop' ? 'Blocca' : 'Rifiuta';
  const what = (!r.service || !r.service.length || r.service.includes('any')) ? 'qualsiasi traffico' : 'il traffico ' + listWords(r.service, '');
  const fz = (r.from || []).includes('any') || !(r.from || []).length ? 'da qualsiasi zona' : 'dalla zona ' + r.from.join(', ');
  const tz = (r.to || []).includes('any') || !(r.to || []).length ? 'qualsiasi zona' : 'la zona ' + r.to.join(', ');
  const a1 = listWords(r.source, '');
  const a2 = listWords(r.destination, '');
  return `${act} ${what} ${fz}${a1 ? ' (' + a1 + ')' : ''} verso ${tz}${a2 ? ' (' + a2 + ')' : ''}.`;
}
const ACTN = { allow: 'Allow', drop: 'Drop', reject: 'Reset-client' };
const ACTIC = { allow: 'okc', drop: 'ban', reject: 'reset' };
function actPill(a) { return h('span', { class: 'act ' + a, title: (ACT[a] || ['', ''])[1] }, icon(ACTIC[a] || 'ban'), ACTN[a] || a); }
function emptyBox(title, text, btn) { return h('div', { class: 'empty' }, h('b', {}, title), text, btn ? h('div', { style: 'margin-top:12px' }, btn) : null); }

function toast(msg, kind) {
  const t = h('div', { class: 'toast ' + (kind || '') }, msg);
  let box = $('#toasts'); if (!box) { box = h('div', { id: 'toasts' }); document.body.append(box); }
  box.append(t); setTimeout(() => t.remove(), kind === 'err' ? 7000 : 3500);
}

// se il server e' stato aggiornato, la scheda aperta si ricarica da sola (una volta per versione)
const BUILD = '__PAFW_BUILD__';
function staleReload(server) {
  if (!server || BUILD.startsWith('__') || server === BUILD) return false;
  try {
    if (sessionStorage.getItem('pafw_reload') === server) return false;
    sessionStorage.setItem('pafw_reload', server);
  } catch (e) { return false; }
  location.reload();
  return true;
}
async function api(method, path, body) {
  const opt = { method, headers: { 'X-PAFW': '1' }, credentials: 'same-origin' };
  if (body !== undefined) { opt.body = JSON.stringify(body); opt.headers['Content-Type'] = 'application/json'; }
  const r = await fetch(path, opt);
  if (staleReload(r.headers.get('X-PAFW-Version'))) return new Promise(() => {});
  let data = {}; try { data = await r.json(); } catch (e) { /* vuoto */ }
  if (r.status === 401 && !path.startsWith('/api/login')) { S.session = null; showLogin(); throw new Error('sessione scaduta'); }
  if (!r.ok) { const e = new Error(data.error || ('HTTP ' + r.status)); e.data = data; e.status = r.status; throw e; }
  return data;
}

function modal(title, body, buttons, wide) {
  const ov = h('div', { id: 'overlay' });
  const close = () => ov.remove();
  const mf = h('div', { class: 'mf' }, [...(buttons || [])].sort((x, y) => (x.label === 'Cancel') - (y.label === 'Cancel')).map(b => h('button', {
    class: 'btn ' + (b.cls || ''), onclick: async () => { const r = b.fn ? await b.fn(close) : null; if (b.keep !== true && r !== false) close(); }
  }, b.label)));
  ov.append(h('div', { class: 'modal' + (wide ? ' wide' : '') }, h('div', { class: 'mh' }, title), h('div', { class: 'mb' }, body), mf));
  document.body.append(ov);
  return close;
}
function showErrors(e, title) {
  const errs = (e.data && e.data.errors) || [];
  modal(title || 'Operazione rifiutata', h('div', {}, h('p', { class: 'err' }, e.message),
    errs.length ? h('ul', {}, errs.map(x => h('li', {}, x))) : null), [{ label: 'Close' }]);
}
function confirmBox(msg, ok, label) {
  modal('Conferma', h('p', {}, msg), [{ label: 'Cancel' }, { label: label || 'OK', cls: 'danger', fn: ok }]);
}

// ---------------------------------------------------------------- form helpers
function tabbed(panes) {
  const bar = h('div', { class: 'mtabs' }), box = h('div'), els = [];
  panes.forEach(([label, el], i) => {
    const t = h('div', { onclick: () => show(i) }, label); bar.append(t); el.style.display = i ? 'none' : ''; box.append(el); els.push([t, el]);
  });
  function show(k) { els.forEach(([t, el], i) => { t.classList.toggle('active', i === k); el.style.display = i === k ? '' : 'none'; }); }
  show(0);
  return h('div', {}, bar, box);
}
function frow(label, el, hint) { return h('div', { class: 'frow' }, h('label', {}, label), h('div', {}, el, hint ? h('div', { class: 'hint' }, hint) : null)); }

// elenco nelle finestre: casella Any, righe con spunta, "Add" con tendina di ricerca, "Delete" in basso
function picker(options, selected, opt) {
  opt = opt || {};
  const opts = () => typeof options === 'function' ? options() : options;
  let sel = (selected || []).filter(x => x !== 'any'), editing = null;
  const marked = new Set();
  const anyCb = opt.any ? h('input', { type: 'checkbox', class: 'anycb', checked: (selected || []).includes('any') || (!selected || !selected.length) && opt.anyDefault,
    onchange: () => { closeEdit(false); redraw(); changed(); } }) : null;
  const isAny = () => !!(anyCb && anyCb.checked);
  const changed = () => { if (opt.onchange) opt.onchange(); };
  const all = h('input', { type: 'checkbox', title: 'Seleziona tutto', onchange: e => { marked.clear(); if (e.target.checked) sel.forEach(v => marked.add(v)); redraw(); } });
  const body = h('div', { class: 'plb' });
  const addBtn = h('button', { class: 'plbtn add', type: 'button', onclick: () => openEdit() }, icon('plus'), 'Add');
  const delBtn = h('button', { class: 'plbtn del', type: 'button', onclick: () => { sel = sel.filter(v => !marked.has(v)); marked.clear(); redraw(); changed(); } }, icon('minus'), 'Delete');
  const box = h('div', { class: 'plist' },
    opt.title ? h('div', { class: 'plt' }, opt.title) : null,
    anyCb ? h('label', { class: 'plany' }, anyCb, ' Any') : null,
    h('div', { class: 'plh' }, all, h('span', {}, opt.head || 'Name')),
    body, h('div', { class: 'plf' }, addBtn, delBtn));
  function addVal(v) {
    v = String(v).trim();
    if (!v) return;
    if (v.toLowerCase() === 'any' && anyCb) { anyCb.checked = true; redraw(); changed(); return; }
    const hit = opts().find(o => o.v === v) || opts().find(o => o.v.toLowerCase() === v.toLowerCase());
    if (hit) v = hit.v;
    if (anyCb) anyCb.checked = false;
    if (!sel.includes(v)) sel.push(v);
    redraw(); changed();
  }
  // chiude la riga in scrittura; keep = il testo gia' scritto non va perso (clic su OK, su un'altra scheda, ecc.)
  function closeEdit(keep) {
    if (!editing) return;
    const e = editing; editing = null;
    document.removeEventListener('mousedown', e.outside, true);
    window.removeEventListener('resize', e.place); document.removeEventListener('scroll', e.place, true);
    const text = e.input.value.trim();
    e.pop.remove(); e.row.remove();
    if (keep && text) addVal(text); else redraw();
  }
  function openEdit() {
    if (editing) { editing.input.focus(); return; }
    const wasAny = isAny();
    if (wasAny) { anyCb.checked = false; changed(); }
    redraw();
    const input = h('input', { type: 'text', class: 'plin', placeholder: opt.free || 'cerca...', autocomplete: 'off', spellcheck: 'false' });
    const row = h('div', { class: 'plr editing' }, input);
    const pop = h('div', { class: 'plpop' });
    let items = [], cur = 0;
    const draw = () => {
      const q = input.value.trim().toLowerCase();
      items = opts().filter(o => !sel.includes(o.v) && (!q || (o.v + ' ' + (o.d || '')).toLowerCase().includes(q)))
        .sort((a, b) => (b.v.toLowerCase().startsWith(q) - a.v.toLowerCase().startsWith(q)))
        .map(o => ({ label: o.v, d: o.d, ic: o.ic, run: () => { closeEdit(false); addVal(o.v); } }));
      if (q && opt.free && !opts().some(o => o.v.toLowerCase() === q)) {
        const literal = /^[0-9]|\/|^(tcp|udp|icmp|gre|esp|vrrp|ospf)$/.test(q);
        items[literal ? 'unshift' : 'push']({ label: 'Usa "' + input.value.trim() + '"', ic: 'plus', cls: 'free', run: () => closeEdit(true) });
      }
      (opt.create || []).forEach(c => items.push({ label: c.label, ic: 'plus', cls: 'new', run: () => { closeEdit(false); newObject(c.kind, addVal); } }));
      cur = Math.min(cur, Math.max(0, items.length - 1));
      pop.replaceChildren(...(items.length ? items.map((it, i) => h('div', { class: 'pli ' + (it.cls || '') + (i === cur ? ' on' : ''), onmousedown: ev => { ev.preventDefault(); it.run(); } },
        icon(it.ic || 'list'), h('span', {}, it.label), it.d ? h('span', { class: 'muted' }, it.d) : null)) : [h('div', { class: 'pli muted' }, 'Nessun elemento')]));
      const on = pop.querySelector('.pli.on'); if (on) on.scrollIntoView({ block: 'nearest' });
    };
    const place = () => {
      if (!input.isConnected) return;
      const r = input.getBoundingClientRect(), below = window.innerHeight - r.bottom - 8, up = below < 160 && r.top > below;
      const hh = Math.max(90, Math.min(240, up ? r.top - 8 : below));
      Object.assign(pop.style, { left: r.left + 'px', width: Math.max(260, r.width) + 'px', maxHeight: hh + 'px', top: up ? '' : r.bottom + 'px', bottom: up ? (window.innerHeight - r.top) + 'px' : '' });
    };
    const outside = ev => { if (!input.isConnected) return closeEdit(false); if (!pop.contains(ev.target) && ev.target !== input) closeEdit(true); };
    input.addEventListener('input', () => { cur = 0; draw(); });
    input.addEventListener('keydown', ev => {
      if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') { ev.preventDefault(); cur = Math.max(0, Math.min(items.length - 1, cur + (ev.key === 'ArrowDown' ? 1 : -1))); draw(); }
      else if (ev.key === 'Enter') {
        ev.preventDefault();
        const q = input.value.trim().toLowerCase(), exact = opts().find(o => o.v.toLowerCase() === q);
        if (exact) { closeEdit(false); addVal(exact.v); }
        else if (items[cur] && !(q && !opt.free && items[cur].cls === 'new')) items[cur].run();
        else closeEdit(true);
      } else if (ev.key === 'Escape') { ev.preventDefault(); ev.stopPropagation(); closeEdit(false); if (wasAny && !sel.length) { anyCb.checked = true; redraw(); changed(); } }
      else if (ev.key === 'Tab') closeEdit(true);
    });
    editing = { input, row, pop, outside, place };
    body.querySelector('.plempty')?.remove();
    body.append(row); (box.closest('#overlay') || document.body).append(pop);
    row.scrollIntoView({ block: 'nearest' }); input.focus(); draw(); place();
    document.addEventListener('mousedown', outside, true);
    window.addEventListener('resize', place); document.addEventListener('scroll', place, true);
  }
  function redraw() {
    [...marked].forEach(v => { if (!sel.includes(v)) marked.delete(v); });
    const off = isAny(), known = new Map(opts().map(o => [o.v, o]));
    box.classList.toggle('isany', off);
    body.replaceChildren(...(off ? [] : sel.map(v => {
      const o = known.get(v), isNew = opt.free && !o, unknown = !opt.free && !o;
      return h('div', { class: 'plr' + (marked.has(v) ? ' sel' : '') + (isNew ? ' new' : '') + (unknown ? ' bad' : ''), title: isNew ? 'Nuovo oggetto: verra\' creato al salvataggio' : unknown ? 'Non esiste' : (o && o.d) || v },
        h('input', { type: 'checkbox', checked: marked.has(v), onchange: e => { e.target.checked ? marked.add(v) : marked.delete(v); redraw(); } }),
        icon(isNew ? 'plus' : (o && o.ic) || 'list'), h('span', { class: 'pln' }, v), o && o.d ? h('span', { class: 'muted' }, o.d) : null);
    })));
    if (!off && !sel.length && !editing) body.append(h('div', { class: 'plempty' }, 'Premi Add per aggiungere'));
    all.disabled = off || !sel.length; all.checked = sel.length > 0 && marked.size === sel.length;
    delBtn.disabled = off || !marked.size;
    if (editing) body.append(editing.row);
  }
  redraw();
  return { el: box, get: () => { closeEdit(true); return isAny() ? ['any'] : sel.slice(); }, peek: () => isAny() ? ['any'] : sel.slice(), addVal };
}

const zoneOpts = () => S.cfg.zones.map(z => ({ v: z.name, ic: 'zone', d: (z.interfaces || []).join(', ') }));
const addrOpts = () => [...S.cfg.addresses.map(a => ({ v: a.name, ic: 'host', d: a.value })), ...S.cfg.address_groups.map(g => ({ v: g.name, ic: 'group', d: 'gruppo: ' + g.members.join(', ') }))];
const svcOpts = () => [...S.cfg.services.map(s => ({ v: s.name, ic: 'port', d: svcDesc(s) })), ...S.cfg.service_groups.map(g => ({ v: g.name, ic: 'stack', d: 'gruppo: ' + g.members.join(', ') }))];
const NEW_ADDR = [{ label: 'New Address', kind: 'addresses' }, { label: 'New Address Group', kind: 'address_groups' }];
const NEW_SVC = [{ label: 'New Service', kind: 'services' }, { label: 'New Service Group', kind: 'service_groups' }];
const FREE_ADDR = '10.0.0.5, 10.0.0.0/24, 10.0.0.1-10.0.0.9';
function cleanService(o) { if (o.protocol !== 'tcp' && o.protocol !== 'udp') { o.dport = ''; o.sport = ''; } if (o.protocol !== 'icmp') o.icmp_type = ''; if (o.protocol !== 'other') o.proto = ''; return o; }
// "New Address / Service" direttamente dalla finestra della regola
function newObject(kind, done) {
  const sc = SCHEMAS[kind], form = buildForm(sc.fields(null), { ...sc.blank }, true);
  modal('Nuovo: ' + sc.singular, form.el, [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => {
    const obj = { ...sc.blank, ...form.get() };
    if (kind === 'services') cleanService(obj);
    if (!obj.name) { toast('Serve un nome', 'err'); return false; }
    if (!await save(kind, [...S.cfg[kind], obj])) return false;
    done(obj.name); toast('Oggetto creato', 'ok');
  } }]);
}
// niente "lista vuota" salvata per sbaglio: o Any o almeno un elemento
function emptyList(pairs) {
  const bad = pairs.filter(([, v]) => !v.length).map(([n]) => n);
  if (bad.length) toast(bad.join(', ') + ': aggiungi almeno un elemento oppure spunta Any', 'err');
  return bad.length > 0;
}
function svcDesc(s) {
  if (s.protocol === 'icmp') return 'icmp' + (s.icmp_type ? ' ' + s.icmp_type : '');
  if (s.protocol === 'other') return 'ip proto ' + s.proto;
  return s.protocol + '/' + (s.dport || 'any');
}
const lst = v => !v || !v.length ? h('span', { class: 'any' }, '-') : v.map(x => h('div', { class: 'item-line' }, x === 'any' ? h('span', { class: 'any' }, 'any') : x));


// lo stato resta in S.auto: la pagina ridisegnata ritrova la spunta accesa
function autoRefresh() {
  const page = S.page;
  S.auto = S.auto || {};
  return h('input', { type: 'checkbox', checked: !!S.auto[page], onchange: e => { S.auto[page] = e.target.checked; autoLoop(); } });
}
function autoLoop() {
  clearTimeout(S.autoT);
  if (!S.auto || !S.auto[S.page]) return;
  S.autoT = setTimeout(async () => {
    const a = document.activeElement;
    // non ridisegnare mentre si scrive o con una finestra aperta
    if (S.session && !S.drag && !$('#overlay') && !(a && /INPUT|SELECT|TEXTAREA/.test(a.tagName) && a.type !== 'checkbox') && $('#content')) await render(true);
    autoLoop();
  }, 5000);
}

// ---------------------------------------------------------------- trascinamento delle regole
// sposta le chiavi indicate prima/dopo la riga di destinazione (target null = in fondo), mantenendo il loro ordine
function moveKeys(list, key, keys, target, after) {
  const set = new Set(keys);
  if (target != null && set.has(target)) return list.slice();
  const moved = list.filter(x => set.has(key(x))), rest = list.filter(x => !set.has(key(x)));
  let at = target == null ? rest.length : rest.findIndex(x => key(x) === target);
  if (at < 0) return list.slice();
  if (target != null && after) at++;
  rest.splice(at, 0, ...moved);
  return rest;
}
function sortableRows(tbody, picked, onMove) {
  let mark = null, drop = null;
  const clear = () => { if (mark) mark.classList.remove('drop-before', 'drop-after'); mark = null; drop = null; };
  const rowOf = e => (e.target.closest ? e.target : e.target.parentElement).closest('tr');
  const stop = () => { clear(); S.drag = null; tbody.querySelectorAll('tr.dragging').forEach(t => t.classList.remove('dragging')); };
  tbody.addEventListener('dragstart', e => {
    const tr = rowOf(e);
    if (!tr || !tr.dataset.key || tr.getAttribute('draggable') !== 'true') { e.preventDefault(); return; }
    const k = tr.dataset.key, keys = picked.has(k) ? [...picked] : [k];
    S.drag = { keys, tbody };
    e.dataTransfer.effectAllowed = 'move';
    e.dataTransfer.setData('text/plain', tr.dataset.name || k);
    const ghost = h('div', { class: 'dragghost' }, keys.length > 1 ? keys.length + ' regole' : tr.dataset.name || k);
    document.body.append(ghost); e.dataTransfer.setDragImage(ghost, -10, 10); setTimeout(() => ghost.remove(), 0);
    setTimeout(() => tbody.querySelectorAll('tr[data-key]').forEach(t => { if (keys.includes(t.dataset.key)) t.classList.add('dragging'); }), 0);
  });
  tbody.addEventListener('dragover', e => {
    if (!S.drag || S.drag.tbody !== tbody) return;
    const sc = $('#content'), box = sc.getBoundingClientRect();
    if (e.clientY < box.top + 70) sc.scrollTop -= 14; else if (e.clientY > box.bottom - 70) sc.scrollTop += 14;
    let tr = rowOf(e); if (!tr) return;
    let target = tr.dataset.key, after = false;
    if (tr.classList.contains('default')) { tr = tbody.querySelector('tr.default'); target = null; }      // sotto le regole predefinite non si va
    else if (!target) return;
    else { const r = tr.getBoundingClientRect(); after = e.clientY > r.top + r.height / 2; }
    if (target != null && S.drag.keys.includes(target)) { clear(); return; }
    e.preventDefault(); e.dataTransfer.dropEffect = 'move';
    clear(); mark = tr; drop = { target, after }; tr.classList.add(after ? 'drop-after' : 'drop-before');
  });
  tbody.addEventListener('dragleave', e => { if (!tbody.contains(e.relatedTarget)) clear(); });
  tbody.addEventListener('drop', e => {
    if (!S.drag || S.drag.tbody !== tbody) return;
    e.preventDefault();
    const d = drop, keys = S.drag.keys; stop();
    if (d) onMove(keys, d.target, d.after);
  });
  tbody.addEventListener('dragend', stop);
}
// salva il nuovo ordine; un solo spostamento alla volta
async function saveOrder(section, before, after) {
  if (S.moving || after.every((x, i) => x === before[i])) return;
  S.moving = true;
  try {
    if (await save(section, after)) toast('Ordine modificato: premi Commit per applicarlo', 'ok');
    await render(true);
  } finally { S.moving = false; }
}

// ---------------------------------------------------------------- tabelle
// caselle di selezione, ricerca, conteggio e barra Add / Delete / Clone in basso
function gridTable(o) {
  S.picked = S.picked || {}; S.find = S.find || {};
  const id = o.id, sel = S.picked[id] = S.picked[id] || new Set();
  const keys = new Set(o.rows.map(o.key));
  [...sel].forEach(k => { if (!keys.has(k)) sel.delete(k); });
  const selectable = o.select !== false;
  const tbody = h('tbody'), count = h('span', { class: 'count' });
  let shown = [];
  const chosen = () => o.rows.filter(r => sel.has(o.key(r)));
  const btns = (o.actions || []).map(a => ({ a, el: h('button', { class: 'btn ' + (a.cls || ''), disabled: true, onclick: () => a.fn(chosen()) }, a.icon ? icon(a.icon) : null, a.label) }));
  const upd = () => {
    const ch = chosen();
    btns.forEach(({ a, el }) => { el.disabled = !!a.disabled || (!a.always && (!ch.length || (a.one && ch.length !== 1) || (!!a.allow && !a.allow(ch)))); });
    all.checked = shown.length > 0 && shown.every(r => sel.has(o.key(r)));
  };
  const all = h('input', { type: 'checkbox', title: 'Seleziona tutto', onchange: e => { shown.forEach(r => e.target.checked ? sel.add(o.key(r)) : sel.delete(o.key(r))); draw(); } });
  const draw = () => {
    const q = (S.find[id] || '').toLowerCase().trim();
    const nodes = o.rows.map((r, i) => {
      const k = o.key(r);
      const cells = o.cols.map(([, f, attrs]) => h('td', attrs || {}, f(r, i)));
      const tr = h('tr', { class: (o.rowClass ? o.rowClass(r) : '') + (sel.has(k) ? ' sel' : ''), ondblclick: () => o.open && o.open(r) });
      if (o.drag) { tr.dataset.key = k; tr.dataset.name = r.name; tr.setAttribute('draggable', q ? 'false' : 'true'); }
      if (selectable) tr.append(h('td', { class: 'cb' }, h('input', { type: 'checkbox', checked: sel.has(k), onchange: e => { e.target.checked ? sel.add(k) : sel.delete(k); tr.classList.toggle('sel', e.target.checked); upd(); } })));
      tr.append(...cells);
      return { r, tr, text: tr.textContent.toLowerCase() };
    });
    const vis = nodes.filter(n => !q || n.text.includes(q));
    shown = vis.map(n => n.r);
    tbody.replaceChildren(...vis.map(n => n.tr));
    if (!vis.length) tbody.append(h('tr', {}, h('td', { colspan: o.cols.length + 1, class: 'muted' }, q ? 'Nessun elemento corrisponde alla ricerca.' : (o.empty || 'Nessun elemento.'))));
    count.textContent = q ? `${vis.length} di ${o.rows.length} elementi` : `${o.rows.length} ${o.rows.length === 1 ? 'elemento' : 'elementi'}`;
    upd();
  };
  if (o.drag) sortableRows(tbody, sel, o.drag);
  const find = h('input', { type: 'text', class: 'find', placeholder: 'Cerca...', value: S.find[id] || '', oninput: e => { S.find[id] = e.target.value; draw(); } });
  draw();
  return h('div', { class: 'gridbox' },
    h('div', { class: 'toolbar searchbar' }, find, count, h('span', { class: 'sp' }), o.top || null),
    h('div', { class: 'tablewrap' }, h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, selectable ? h('th', { class: 'cb' }, all) : null, o.cols.map(c => h('th', {}, c[0])))), tbody)),
    btns.length ? h('div', { class: 'toolbar bottombar' }, btns.map(b => b.el)) : null);
}
const nameLink = (text, fn) => h('span', { class: 'name', onclick: fn }, text);
function copyName(list, base) { let n = base + '-copy'; while (list.some(x => x.name === n)) n += '-2'; return n; }

function ago(iso) {
  if (!iso) return '-';
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 90) return Math.round(s) + ' s fa';
  if (s < 5400) return Math.round(s / 60) + ' min fa';
  if (s < 129600) return Math.round(s / 3600) + ' h fa';
  return Math.round(s / 86400) + ' g fa';
}
function downloadJson(obj, name) {
  const a = h('a', { href: URL.createObjectURL(new Blob([JSON.stringify(obj, null, 1)], { type: 'application/json' })), download: name });
  document.body.append(a); a.click(); a.remove();
}
function renameBox(kind, old, label) {
  const nn = h('input', { type: 'text', value: old, style: 'width:100%' });
  modal('Rinomina ' + label, h('div', {}, frow('Nome attuale', h('b', {}, old)), frow('Nuovo nome', nn, 'Tutti i riferimenti (gruppi, regole, NAT, setup) vengono aggiornati.')),
    [{ label: 'Cancel' }, { label: 'Rename', cls: 'primary', fn: async () => {
      try {
        const r = await api('POST', '/api/rename', { rev: S.rev, kind, old, new: nn.value.trim() });
        S.cfg = r.config; S.rev = r.rev; await refreshStatus(); render(); toast(`Rinominato (${r.updated_refs} riferimenti aggiornati)`, 'ok');
      } catch (e) { showErrors(e, 'Rinomina rifiutata'); return false; }
    } }]);
}
function hitCell(hit, pk) {
  return h('td', { class: 'num', title: hit ? `${fmtBytes(hit.bytes)} - primo hit: ${hit.first ? hit.first.replace('T', ' ') : '-'}` : '' }, S.status.never_committed ? '-' : fmtNum(hit ? hit.pkts : 0));
}
function lastCell(hit) {
  return h('td', { class: 'muted', title: hit && hit.last ? hit.last.replace('T', ' ') : '' }, S.status.never_committed ? '-' : (hit && hit.last ? ago(hit.last) : 'mai'));
}

// ---------------------------------------------------------------- salvataggio
async function save(section, data) {
  try {
    const r = await api('PUT', '/api/config/' + section, { rev: S.rev, data });
    S.cfg = r.config; S.rev = r.rev; await refreshStatus(); return true;
  } catch (e) { showErrors(e, 'Modifica rifiutata'); return false; }
}

// ---------------------------------------------------------------- login / shell
function showLogin(why) {
  clearInterval(S.tick); clearTimeout(S.autoT);
  const u = h('input', { type: 'text', placeholder: 'Name', autocomplete: 'username' });
  const p = h('input', { type: 'password', placeholder: 'Password', autocomplete: 'current-password' });
  const msg = h('div', { class: 'err' }, why || '');
  const go = async () => {
    try { await api('POST', '/api/login', { user: u.value, password: p.value }); await boot(); }
    catch (e) { msg.textContent = e.message; }
  };
  p.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
  document.body.classList.add('loginbg');
  $('#app').replaceChildren(h('div', { class: 'login' }, h('div', { class: 'lh' }, h('span', { class: 'mark' }, 'FW'), h('div', {}, 'LNX Manager', h('div', { class: 'ls' }, 'Gestione firewall iptables'))),
    h('div', { class: 'lb' }, u, p, h('button', { class: 'btn primary', onclick: go }, 'Log In'), msg)));
  u.focus();
}

const TABS = [['dashboard', 'Dashboard', ''], ['monitor', 'Monitor', ''], ['policies', 'Policies', ''], ['objects', 'Objects', ''], ['network', 'Network', ''], ['device', 'Device', '']];
const NAV = {
  dashboard: [], monitor: [['traffic', 'Traffic (log)', 'list']], policies: [['security', 'Security', 'policies'], ['nat', 'NAT', 'swap']],
  objects: [['addresses', 'Addresses', 'host'], ['address_groups', 'Address Groups', 'group'], ['services', 'Services', 'port'], ['service_groups', 'Service Groups', 'stack']],
  network: [['zones', 'Zones', 'zone'], ['interfaces', 'Interfaces', 'eth'], ['routes', 'Static Routes', 'swap']],
  device: [['setup', 'Setup', 'sliders'], ['management', 'Management', 'user'], ['ha', 'High Availability', 'swap'], ['backup', 'Import / Export', 'disk'], ['audit', 'Config Audit', 'check'], ['live', 'Live Ruleset', 'code'], ['users', 'Administrators', 'user'], ['authn', 'Authentication (AD)', 'key'], ['auditlog', 'Audit Log', 'clock']],
};
const HELP = {
  dashboard: 'Stato del firewall in un colpo d\'occhio: risorse, interfacce, regole piu\' usate e ultimi commit.',
  traffic: 'Eventi registrati dal kernel: connessioni bloccate (o permesse) dalle regole con il Log attivo e dalle regole predefinite. <b>Per vedere qui un blocco, attiva "Registra nel log" sulla regola.</b>',
  security: 'Le regole decidono cosa puo\' passare <b>tra una zona e l\'altra</b>. Si leggono dall\'alto verso il basso e vale la <b>prima</b> che corrisponde; se nessuna corrisponde, vale la regola predefinita in fondo. Le modifiche restano in bozza finche\' non premi <b>Commit</b>.',
  nat: 'La NAT traduce gli indirizzi (es. far uscire la LAN su Internet con l\'IP pubblico, o girare una porta verso un server interno). E\' una lista separata dalle regole di sicurezza.',
  addresses: 'Singoli IP, reti (CIDR) o intervalli con un nome, da riusare nelle regole. Nelle regole puoi anche scrivere direttamente un IP: l\'oggetto viene creato da solo.',
  address_groups: 'Un gruppo raccoglie piu\' indirizzi sotto un nome unico: nelle regole usi il gruppo invece di ripetere gli IP.',
  services: 'Un servizio e\' un protocollo con le sue porte (es. tcp 443). Per bloccare o permettere solo una porta usa un servizio. Nelle regole puoi scrivere direttamente <b>tcp/23</b>: il servizio viene creato da solo.',
  service_groups: 'Un gruppo di servizi raccoglie piu\' porte/protocolli (es. "Web" = http + https).',
  management: 'Chi puo\' raggiungere il firewall stesso (chain <b>INPUT</b>): da quali IP o subnet, da quale interfaccia e per quali servizi. Tutto cio\' che non e\' elencato viene scartato. La chain <b>OUTPUT</b> e\' sempre ACCEPT; il traffico che attraversa il firewall (<b>FORWARD</b>) si decide in Policies.',
  ha: 'Stato del cluster e sincronizzazione tra i nodi. La zona HA lascia passare qualsiasi porta tra i nodi ed e\' obbligatoria.',
  zones: 'Una zona raggruppa una o piu\' interfacce di rete con lo stesso livello di fiducia (LAN, DMZ, Internet...). Le regole si scrivono sempre tra zone.',
  routes: 'Le rotte statiche dicono al sistema da quale gateway mandare il traffico verso una rete. Vengono applicate su questo nodo e <b>sincronizzate sugli altri nodi</b> a ogni commit (il nodo di riserva non riceve nulla). Da Device > Config Audit puoi ricaricare una versione precedente.',
  interfaces: 'Interfacce reali del sistema operativo e la zona a cui appartengono. Un\'interfaccia senza zona non puo\' far transitare traffico.',
  setup: 'Impostazioni generali. L\'ingranaggio di ogni riquadro apre la modifica; con OK finisce in bozza e diventa attiva con il <b>Commit</b>.',
  backup: 'Esporta la configurazione per averne una copia (o spostarla su un altro nodo) e importa le regole iptables gia\' presenti sul firewall per migrare senza riscriverle a mano.',
  audit: 'Confronta la bozza con la configurazione attiva e con le versioni precedenti; da qui puoi tornare a una versione passata.',
  live: 'Le regole iptables che il kernel sta applicando in questo momento, esattamente come sono.',
  users: 'Utenti locali della GUI. Gli utenti Active Directory non vanno creati qui: entrano con il loro account di dominio se l\'autenticazione AD e\' attiva.',
  authn: 'Accesso con le credenziali di dominio e ruolo (amministratore / sola lettura) in base ai gruppi AD. Gli utenti locali restano sempre validi come accesso di emergenza.',
  auditlog: 'Chi ha fatto cosa e quando (login, modifiche, commit, ripristini).'
};

async function boot() {
  document.body.classList.remove('loginbg');
  S.session = await api('GET', '/api/session'); S.realRole = S.session.role;
  const c = await api('GET', '/api/config'); S.cfg = c.config; S.rev = c.rev;
  $('#app').replaceChildren(h('div', { id: 'topbar' }), h('div', { id: 'banner' }), h('div', { id: 'main' }, h('div', { id: 'nav' }), h('div', { id: 'content' })), h('div', { id: 'footer' }));
  await refreshStatus();
  if (S.snap) go('monitor', 'traffic'); else go('dashboard', 'dashboard');
  clearInterval(S.tick);
  S.tick = setInterval(() => { refreshStatus().catch(() => {}); }, 3000);
}

function go(tab, page) { S.tab = tab; S.page = page || (NAV[tab][0] ? NAV[tab][0][0] : tab); S.sel.clear(); S.picked = {}; S.find = {}; render().then(autoLoop); }

async function refreshStatus() {
  S.status = await api('GET', '/api/status');
  S.realRole = S.realRole || S.session.role;
  S.cluster = S.status.cluster ? await api('GET', '/api/cluster') : null;
  const eff = S.cluster && S.cluster.enabled && !S.cluster.writable ? 'readonly' : S.realRole;
  const flipped = eff !== S.session.role; S.session.role = eff;
  S.statusAt = Date.now();
  chrome();
  if (flipped && S.page && !S.drag && !$('#overlay')) render();
}

function chrome() {
  const st = S.status, ro = S.session.role !== 'admin';
  $('#topbar').replaceChildren(
    h('div', { class: 'logo' }, h('span', { class: 'mark' }, 'FW'), 'LNX Manager'),
    ...TABS.map(([k, l, ic]) => h('div', { class: 'tab' + (S.tab === k ? ' active' : ''), onclick: () => go(k) }, l)),
    h('div', { class: 'spacer' }),
    h('div', { class: 'right' },
      h('span', { class: 'cfgstate' }, st.dirty ? 'Candidate config modified' : 'Running = Candidate'),
      S.session.dry_run ? h('span', { class: 'badge-dry' }, 'DRY-RUN') : null,
      h('button', { class: 'revert-btn', disabled: ro || !st.dirty, title: 'Scarta le modifiche non ancora applicate', onclick: revertCandidate }, icon('refresh'), 'Revert Changes'),
      h('button', { class: 'commit-btn' + (st.dirty ? ' dirty' : ''), disabled: ro, title: st.dirty ? 'Ci sono modifiche in bozza non ancora applicate' : 'Nessuna modifica in sospeso', onclick: openCommit }, icon('check'), st.dirty ? 'Commit \u25cf' : 'Commit')));
  const bn = [];
  const cl = S.cluster;
  if (cl && cl.enabled && !cl.writable) bn.push(h('div', { class: 'b-warn' }, h('b', {}, 'Nodo in sola lettura: '), cl.reason));
  if (cl && cl.enabled && cl.spare_active) bn.push(h('div', { class: 'b-crit' }, h('b', {}, 'Il VIP e\' sul nodo di riserva: '), 'il traffico passa SENZA regole di firewall.'));
  if (st.never_committed) bn.push(h('div', { class: 'b-info' }, 'Nessun commit eseguito: il ruleset del firewall non e\' ancora gestito da questa GUI. Il primo commit SOSTITUISCE l\'intera tabella filter (e nat, se gestita). Se il firewall ha gia\' regole: Device > Import / Export.'));
  if (st.drift) bn.push(h('div', { class: 'b-warn' }, 'Drift rilevato: le iptables attive sul firewall non coincidono con l\'ultimo commit (modifiche manuali?). Vedi Device > Live Ruleset. Un nuovo commit le sovrascrive.'));
  $('#banner').replaceChildren(...bn);
  $('#nav').replaceChildren(...(NAV[S.tab] || []).map(([k, l, ic]) => h('div', { class: 'item' + (S.page === k ? ' active' : ''), onclick: () => go(S.tab, k) }, icon(ic), h('span', {}, l))));
  $('#nav').style.display = (NAV[S.tab] || []).length ? '' : 'none';
  $('#footer').replaceChildren(h('span', {}, S.session.user + ' (' + S.session.role + ')'), h('a', { onclick: logout }, 'Logout'),
    h('span', {}, S.session.hostname), cl && cl.enabled ? h('span', {}, 'HA: ' + (cl.nodes.find(n => n.me) || {}).role + ((cl.nodes.find(n => n.me) || {}).holds_vip ? ' (active)' : ' (passive)')) : '', h('span', {}, 'v' + S.session.version), h('span', { class: 'sp' }), h('a', { class: 'tasks-link', onclick: openTasks }, icon('list'), 'Tasks'));
}

async function logout() { try { await api('POST', '/api/logout', {}); } catch (e) { /* ok */ } showLogin(); }

function helpIcon(html) {
  const pop = h('span', { class: 'pop' }); pop.innerHTML = html;
  return h('span', { class: 'help', tabindex: '0', 'aria-label': 'Informazioni' }, h('span', { class: 'i' }, 'i'), pop);
}
async function render(quiet) {
  chrome();
  const c = $('#content'), top = c.scrollTop, page = S.page;
  if (quiet !== true) S.drag = null;
  if (quiet !== true) c.replaceChildren(h('p', { class: 'muted' }, 'Caricamento...'));
  try {
    const fn = PAGES[page];
    const el = await fn();
    if (page !== S.page || (quiet === true && S.drag)) return;
    const hd = el.querySelector && el.querySelector(':scope > h2');
    // i testi di aiuto finiscono tutti dentro la (i) accanto al titolo
    const notes = [HELP[page], ...[...el.querySelectorAll(':scope > p.hint')].map(p => { p.remove(); return p.innerHTML; })].filter(Boolean);
    if (hd && notes.length) hd.append(helpIcon(notes.join('<br><br>')));
    el.querySelectorAll(':scope > table.grid').forEach(t => { const w = h('div', { class: 'tablewrap' }); t.replaceWith(w); w.append(t); });
    if (hd) hd.append(h('span', { class: 'sp' }), h('button', { class: 'gear', title: 'Refresh', onclick: () => render() }, icon('refresh')));
    c.replaceChildren(el);
    if (quiet === true) c.scrollTop = top;
  } catch (e) { c.replaceChildren(h('p', { class: 'err' }, 'Errore: ' + e.message)); }
}

async function openTasks() {
  let r; try { r = await api('GET', '/api/tasks'); } catch (e) { return showErrors(e); }
  const res = t => h('span', { class: 'pill ' + ({ ok: 'up', error: 'drop', warning: 'reject' }[t.result] || 'down') }, ({ ok: 'OK', error: 'Failed', warning: 'Warning', running: 'In corso' })[t.result] || t.result);
  modal('Task Manager', r.tasks.length ? h('div', { class: 'scroll' }, h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Quando', 'Type', 'Utente', 'Result', 'Dettagli'].map(x => h('th', {}, x)))),
    h('tbody', {}, r.tasks.map(t => h('tr', {}, h('td', { class: 'mono' }, t.time.replace('T', ' ')), h('td', {}, t.type), h('td', {}, t.user), h('td', {}, res(t)), h('td', {}, t.detail || '-')))))) : h('p', { class: 'muted' }, 'Nessun task eseguito su questo nodo.'), [{ label: 'Close' }], true);
}

// ---------------------------------------------------------------- commit
async function revertCandidate() {
  confirmBox('Scartare tutte le modifiche non committate e tornare alla running config?', async () => {
    try { await api('POST', '/api/config/revert', {}); const c = await api('GET', '/api/config'); S.cfg = c.config; S.rev = c.rev; await refreshStatus(); render(); toast('Modifiche scartate', 'ok'); }
    catch (e) { showErrors(e); }
  }, 'Revert');
}

function colorDiff(t) {
  const pre = h('pre', { class: 'diff' });
  if (!t.trim()) { pre.textContent = '(nessuna differenza)'; return pre; }
  for (const ln of t.split('\n')) pre.append(h('div', { class: ln.startsWith('+') ? 'p' : ln.startsWith('-') ? 'm' : ln.startsWith('@@') ? 'h' : '' }, ln || ' '));
  return pre;
}

async function openCommit() {
  let pv;
  try { pv = await api('GET', '/api/preview'); } catch (e) { return showErrors(e); }
  const comment = h('input', { type: 'text', placeholder: 'Commento (opzionale)' }); comment.style.width = '100%';
  const peers = S.cluster && S.cluster.enabled ? S.cluster.nodes.filter(n => !n.me) : (S.cfg.settings.peers || []).filter(p => !p.disabled);
  const push = h('input', { type: 'checkbox', checked: true });
  const opIcon = { add: '+', del: '\u2212', mod: '~', move: '\u2195' }, opLbl = { add: 'aggiunto', del: 'rimosso', mod: 'modificato', move: 'spostato' };
  const chg = (pv.changes || []).length ? h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['', 'Type', 'Oggetto', 'Dettaglio'].map(x => h('th', {}, x)))),
    h('tbody', {}, pv.changes.map(c => h('tr', {}, h('td', { class: 'chg ' + c.op }, opIcon[c.op]), h('td', {}, c.section), h('td', {}, h('b', {}, c.name), ' ', h('span', { class: 'muted' }, opLbl[c.op])), h('td', { class: 'hint' }, c.detail || ''))))) : h('p', { class: 'muted' }, 'Nessuna modifica alla configurazione rispetto alla running config.');
  const views = { chg, cfg: colorDiff(pv.cfg_diff), rules: h('pre', { class: 'diff' }, pv.rules || '(vuoto)'), live: colorDiff(pv.live_diff) };
  const holder = h('div'); const tabs = h('div', { class: 'mtabs' });
  const show = k => { holder.replaceChildren(views[k]); [...tabs.children].forEach(t => t.classList.toggle('active', t.dataset.k === k)); };
  [['chg', 'Cosa cambia (' + ((pv.changes || []).length) + ')'], ['live', 'Differenze vs iptables attive'], ['cfg', 'Diff JSON'], ['rules', 'Ruleset generato']].forEach(([k, l]) => tabs.append(h('div', { 'data-k': k, onclick: () => show(k) }, l)));
  show('chg');
  const body = h('div', {},
    pv.errors.length ? h('div', { class: 'b-crit', style: 'padding:8px;margin-bottom:8px' }, h('b', {}, 'Commit non possibile:'), h('ul', {}, pv.errors.map(x => h('li', {}, x)))) : null,
    pv.warnings.length ? h('div', { class: 'b-warn', style: 'padding:8px;margin-bottom:8px' }, pv.warnings.map(x => h('div', {}, x))) : null,
    tabs, holder, h('div', { style: 'margin-top:10px' }, comment),
    peers.length ? h('div', {}, h('label', {}, push, ` Invia anche agli altri nodi: ${peers.map(p => p.name).join(', ')}`)) : null);
  modal('Commit: anteprima delle modifiche', body, [{ label: 'Cancel' }, {
    label: 'Commit', cls: 'primary', fn: () => {
      if (pv.errors.length) { toast('Correggi prima gli errori', 'err'); return false; }
      setTimeout(() => runCommit({ comment: comment.value, push: push.checked }), 0);
    }
  }], true);
}

const STEP_TXT = { pending: 'In attesa', running: 'In corso...', ok: 'OK', fail: 'Fallito', skip: 'Non eseguito' };
function stepList(steps) {
  return h('table', { class: 'grid steps' }, h('tbody', {}, (steps || []).map(s => h('tr', { class: 's-' + s.state },
    h('td', { class: 'st' }, h('i', {})), h('td', {}, s.label, s.detail ? h('div', { class: 'hint' }, s.detail) : null), h('td', { class: 'res' }, STEP_TXT[s.state] || s.state)))));
}
// finestra di stato del commit
async function runCommit(req) {
  const head = h('div', { class: 'jobhead' }), prog = h('div', { class: 'bar' }, h('i', {})), list = h('div'), extra = h('div');
  modal('Commit Status', h('div', {}, head, prog, list, extra), [{ label: 'Close', fn: () => { if (S.session) render(true); } }], true);
  const show = (steps, result) => {
    list.replaceChildren(stepList(steps));
    const n = (steps || []).length, done = (steps || []).filter(s => s.state !== 'pending' && s.state !== 'running').length;
    prog.firstChild.style.width = (result ? 100 : n ? Math.round(done / n * 100) : 5) + '%';
    prog.firstChild.style.background = result === 'error' ? 'var(--drop)' : result === 'warning' ? 'var(--reject)' : result === 'ok' ? 'var(--allow)' : 'var(--primary)';
    head.replaceChildren(h('span', {}, 'Operation: ', h('b', {}, 'Commit')), h('span', {}, 'Status: ', h('b', {}, result ? 'Completed' : 'Active')),
      h('span', {}, 'Result: ', h('b', { class: result === 'error' ? 'err' : result === 'ok' ? 'ok' : result ? 'warnx' : '' }, result ? { ok: 'Successful', warning: 'Successful with warnings', error: 'Failed' }[result] : 'Pending')));
  };
  let finished = false, before = 0;
  try { before = (await api('GET', '/api/commit/status')).id; } catch (e) { /* ok */ }
  show([], null);
  (async () => {
    while (!finished && list.isConnected) {
      await new Promise(r => setTimeout(r, 400));
      try { const st = await api('GET', '/api/commit/status'); if (!finished && st.id > before) show(st.steps, null); } catch (e) { /* il commit prosegue */ }
    }
  })();
  let res = null, error = null;
  try { res = await api('POST', '/api/commit', req); } catch (e) { error = e; }
  finished = true;
  let st = { steps: [], result: 'error' };
  try { st = await api('GET', '/api/commit/status'); } catch (e) { /* sessione persa */ }
  if (error && !(st.id > before)) st = { steps: [], result: 'error' };
  show(st.steps, st.result || (error ? 'error' : 'ok'));
  const lines = [];
  if (error) lines.push(h('p', { class: 'err' }, error.message), h('ul', {}, ((error.data && error.data.errors) || []).map(x => h('li', {}, x))));
  if (res && res.push && res.push.length) lines.push(h('h4', {}, 'Altri nodi'), h('table', { class: 'grid' }, h('tbody', {}, res.push.map(x => h('tr', {}, h('td', {}, x.peer), h('td', {}, dot(x.ok ? 'green' : 'red'), x.ok ? 'OK' : 'Errore'), h('td', { class: 'hint' }, x.msg))))));
  extra.replaceChildren(...lines);
  if (S.session) await refreshStatus().catch(() => {});
}

// ---------------------------------------------------------------- pagine
const PAGES = {};

// ---- Dashboard
function meter(pct, label) {
  const p = Math.max(0, Math.min(100, pct || 0)), col = p >= 90 ? 'var(--drop)' : p >= 70 ? 'var(--reject)' : 'var(--allow)';
  return h('div', {}, label, h('div', { class: 'bar' }, h('i', { style: `width:${p}%;background:${col}` })));
}
PAGES.dashboard = async () => {
  const [sys, ifs, hist] = await Promise.all([api('GET', '/api/system'), api('GET', '/api/interfaces'), api('GET', '/api/history')]);
  let hits = {}; try { hits = (await api('GET', '/api/stats')).hits; } catch (e) { /* ok */ }
  const W = (t, b) => h('div', { class: 'widget' }, h('div', { class: 'wt' }, t), h('div', { class: 'wb' }, b));
  const kv = rows => h('div', { class: 'kv' }, rows.flatMap(([k, v]) => [h('div', { class: 'k' }, k), h('div', {}, v)]));
  const ct = sys.conntrack_max ? Math.round(sys.conntrack / sys.conntrack_max * 100) : 0;
  const ruleName = id => (S.cfg.rules.find(r => r.id === id) || {}).name || id;
  const top = Object.entries(hits).filter(([id]) => S.cfg.rules.some(r => r.id === id)).sort((a, b) => b[1].pkts - a[1].pkts).slice(0, 8);
  const active = S.cfg.rules.filter(r => !r.disabled), nBlock = active.filter(r => r.action !== 'allow').length;
  const tot = Object.entries(hits).filter(([id]) => /^[rn]\d+$/.test(id)).reduce((a, [, v]) => a + v.pkts, 0);
  const tile = (v, l, cls) => h('div', { class: 'tile ' + (cls || '') }, h('div', { class: 'tv' }, v), h('div', { class: 'tl' }, l));
  return h('div', {}, h('h2', {}, 'Dashboard'),
    h('div', { class: 'toolbar' }, h('span', { class: 'sp' }), h('label', {}, autoRefresh(), 'auto refresh 5s (CPU / RAM live)')),
    sys.warnings.length ? h('div', { class: 'b-warn', style: 'padding:6px 12px' }, sys.warnings.map(x => h('div', {}, '\u26a0 ' + x))) : null,
    h('div', { class: 'widgets' },
      S.cluster && S.cluster.enabled ? W('High Availability', haWidget(S.cluster)) : null,
      W('General Information', kv([['Nome host', sys.hostname], ['Kernel', sys.kernel], ['iptables', sys.iptables], ['Versione GUI', sys.version],
        ['Uptime', fmtUp(sys.uptime)], ['Peer HA', S.cluster && S.cluster.enabled ? S.cluster.nodes.filter(n => !n.me).map(n => n.name).join(', ') : sys.peers.length ? sys.peers.join(', ') : '-'],
        ['Ultimo commit', S.status.last_commit ? `${S.status.last_commit.time.replace('T', ' ')} (${S.status.last_commit.user})` : 'mai']])),
      W('System Resources', kv([
        ['CPU', meter(sys.cpu_percent, `${sys.cpu_percent.toFixed(1)}%  (${sys.cpu_cores} core)`)],
        ['RAM', meter(Math.round((sys.mem_total_mb - sys.mem_avail_mb) / Math.max(1, sys.mem_total_mb) * 100), `${sys.mem_total_mb - sys.mem_avail_mb} / ${sys.mem_total_mb} MB (${Math.round((sys.mem_total_mb - sys.mem_avail_mb) / Math.max(1, sys.mem_total_mb) * 100)}%)`)],
        ['Load average', sys.load.map(x => x.toFixed(2)).join(' / ')],
        ['Conntrack', meter(ct, `${fmtNum(sys.conntrack)} / ${fmtNum(sys.conntrack_max)} (${ct}%)`)]])),
      W('Interfaces', h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Interface', 'Status', 'Zone', 'IP'].map(x => h('th', {}, x)))),
        h('tbody', {}, ifs.interfaces.map(i => h('tr', {}, h('td', {}, i.name), h('td', {}, h('span', { class: 'pill ' + (i.state === 'up' ? 'up' : 'down') }, i.state)),
          h('td', {}, i.zone || h('span', { class: 'any' }, 'senza zona')), h('td', { class: 'mono' }, i.addrs.join(', ') || '-')))))),
      W('Top Rules (packets)', top.length ? h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Regola', 'Hit Count', 'Byte'].map(x => h('th', {}, x)))),
        h('tbody', {}, top.map(([id, v]) => h('tr', {}, h('td', {}, ruleName(id)), h('td', { class: 'num' }, fmtNum(v.pkts)), h('td', { class: 'num' }, fmtBytes(v.bytes)))))) : h('span', { class: 'muted' }, 'Nessun traffico contato (o nessun commit).')),
      W('Config Logs (last commits)', hist.history.length ? h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Quando', 'Utente', 'Commento'].map(x => h('th', {}, x)))),
        h('tbody', {}, hist.history.slice(0, 6).map(x => h('tr', {}, h('td', {}, x.time.replace('T', ' ')), h('td', {}, x.user), h('td', {}, x.comment || '-'))))) : h('span', { class: 'muted' }, 'Nessun commit.'))));
};

// ---- Monitor / Traffic
/*FILTER-START*/
// Sintassi dei filtri: (addr.src in 10.0.0.0/24) and ((port.dst eq 443) or (port.dst eq 80))
const F_FIELDS = ['addr.src', 'addr.dst', 'addr', 'port.src', 'port.dst', 'port', 'proto', 'action', 'rule', 'interface.src', 'interface.dst', 'interface', 'receive_time'];
const protoName = p => ({ '2': 'IGMP', '47': 'GRE', '50': 'ESP', '112': 'VRRP' }[p] || p || '');
const ip4num = s => { const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s || ''); return m && m.slice(1).every(x => +x < 256) ? ((+m[1] << 24) | (+m[2] << 16) | (+m[3] << 8) | +m[4]) >>> 0 : null; };
function inNet(ip, net) {
  const [base, bits] = net.split('/'); const a = ip4num(ip), b = ip4num(base);
  if (b === null || (bits !== undefined && !(/^\d+$/.test(bits) && +bits <= 32))) throw new Error('indirizzo non valido: ' + net);
  const n = bits === undefined ? 32 : +bits, mask = n === 0 ? 0 : (0xffffffff << (32 - n)) >>> 0;
  return a !== null && ((a & mask) >>> 0) === ((b & mask) >>> 0);
}
function normTime(v, end) {
  const m = /^(\d{4})[\/-](\d\d)[\/-](\d\d)(?:[ T](\d\d)(?::(\d\d)(?::(\d\d))?)?)?$/.exec(v);
  if (!m) throw new Error('data non valida: ' + v + " (usa 'AAAA/MM/GG HH:MM:SS')");
  return `${m[1]}-${m[2]}-${m[3]}T${m[4] || (end ? '23' : '00')}:${m[5] || (end ? '59' : '00')}:${m[6] || (end ? '59' : '00')}`;
}
function leaf(field, op, val) {
  if (!F_FIELDS.includes(field)) throw new Error('campo sconosciuto: ' + field);
  const neg = op === 'neq' || op === 'notin';
  if (field === 'receive_time') {
    if (op !== 'geq' && op !== 'leq') throw new Error('receive_time vuole geq oppure leq');
    const t = normTime(val, op === 'leq');
    return l => { const x = String(l.time).slice(0, 19); return op === 'geq' ? x >= t : x <= t; };
  }
  if (!['eq', 'neq', 'in', 'notin', 'contains'].includes(op)) throw new Error('operatore non valido: ' + op);
  const v = val.toLowerCase();
  let get;
  if (field.startsWith('addr')) {
    const keys = field === 'addr.src' ? ['src'] : field === 'addr.dst' ? ['dst'] : ['src', 'dst'];
    inNet('0.0.0.0', val);
    get = l => keys.some(k => inNet(l[k], val));
  } else if (field.startsWith('port')) {
    if (!/^\d{1,5}(-\d{1,5})?$/.test(val)) throw new Error('porta non valida: ' + val);
    const [lo, hi] = val.split('-').map(Number), keys = field === 'port.src' ? ['sport'] : field === 'port.dst' ? ['dport'] : ['sport', 'dport'];
    get = l => keys.some(k => l[k] !== '' && l[k] !== undefined && +l[k] >= lo && +l[k] <= (hi === undefined ? lo : hi));
  } else if (field === 'proto') get = l => protoName(l.proto).toLowerCase() === v || String(l.proto).toLowerCase() === v;
  else if (field === 'action') { const a = { deny: 'drop', 'reset-client': 'reject' }[v] || v; get = l => l.action === a; }
  else if (field === 'rule') get = l => op === 'contains' ? l.rule.toLowerCase().includes(v) : l.rule.toLowerCase() === v;
  else {
    const keys = field === 'interface.src' ? ['in'] : field === 'interface.dst' ? ['out'] : ['in', 'out'];
    get = l => keys.some(k => String(l[k]).toLowerCase() === v);
  }
  return neg ? l => !get(l) : get;
}
function compileFilter(text) {
  const q = (text || '').trim();
  if (!q) return () => true;
  // senza operatori e' una semplice ricerca di testo
  if (!/\s(eq|neq|in|notin|geq|leq|contains)\s/i.test(q)) {
    const n = q.toLowerCase();
    return l => Object.values(l).join(' ').toLowerCase().includes(n);
  }
  const tok = q.match(/\(|\)|'[^']*'|"[^"]*"|[^\s()'"]+/g) || [];
  let i = 0, depth = 0;
  const peek = () => (tok[i] || '').toLowerCase();
  const next = () => { if (i >= tok.length) throw new Error('filtro incompleto'); return tok[i++]; };
  const or = () => { let f = and(); while (peek() === 'or') { next(); const a = f, b = and(); f = l => a(l) || b(l); } return f; };
  const and = () => { let f = unary(); while (peek() === 'and') { next(); const a = f, b = unary(); f = l => a(l) && b(l); } return f; };
  const unary = () => {
    if (peek() === 'not') { next(); const f = unary(); return l => !f(l); }
    if (peek() === '(') {
      next(); if (++depth > 40) throw new Error('troppe parentesi annidate');
      const f = or(); if (next() !== ')') throw new Error('manca una parentesi )'); depth--; return f;
    }
    const field = next().toLowerCase(), op = next().toLowerCase(), raw = next();
    if (raw === '(' || raw === ')') throw new Error('valore mancante dopo ' + op);
    return leaf(field, op, raw.replace(/^['"]|['"]$/g, ''));
  };
  const f = or();
  if (i < tok.length) throw new Error('testo in piu\': ' + tok[i] + ' (manca and / or?)');
  return f;
}
const addFilter = (cur, expr, join) => !cur.trim() ? expr : cur.includes(expr) ? cur : `${cur.trim()} ${join} ${expr}`;
/*FILTER-END*/
const TITLE = document.title;
const ACTLOG = { allow: 'allow', drop: 'drop', reject: 'reset-client' };
PAGES.traffic = async () => {
  let timer = null, logs = [], join = 'and', offset = 0, more = false, store = {}, partial = null, seq = 0, oldRules = false, secs = 0, readErr = null;
  S.logFilter = S.logFilter || ''; S.logApplied = S.logApplied || '';
  const body = h('tbody'); const info = h('span', { class: 'muted' }); const err = h('div', { class: 'ferr' });
  const storeInfo = h('span', { class: 'muted' }), warn = h('div', { class: 'ferr' });
  S.logRange = S.logRange || '0'; S.logLimit = S.logLimit || '100';
  const inp = h('input', { type: 'text', class: 'filterbar', value: S.logFilter, spellcheck: 'false', placeholder: "es. (addr.src in 10.255.0.3) and (port.dst eq 2224)   -   oppure clicca un valore nella tabella",
    onkeydown: e => { if (e.key === 'Enter') apply(); }, oninput: e => { S.logFilter = e.target.value; e.target.classList.toggle('pending', S.logFilter !== S.logApplied); if (!e.target.value) apply(); } });
  const click = (field, value, shown, op) => value === '' || value === undefined || value === '-' ? (shown || '-') : h('a', { class: 'fl', title: 'Aggiungi al filtro (poi Invio o Apply)', onclick: () => {
    const v = /[\s()]/.test(value) ? `'${value}'` : value;
    inp.value = S.logFilter = addFilter(inp.value, `(${field} ${op || 'eq'} ${v})`, join); inp.classList.toggle('pending', inp.value !== S.logApplied);
  } }, shown === undefined ? value : shown);
  const stamp = v => v ? v.replace('T', ' ') + (v.length === 16 ? ':00' : '') : '';
  // i periodi "Last ..." li calcola il firewall (il PC di chi guarda puo' avere un altro fuso); Da/A sono in ora del firewall
  const snapId = S.snap, snapInfo = h('span', {});
  // "Blocca": copia degli ultimi 15 minuti in una nuova scheda; questa continua a mostrare il traffico
  const freeze = async () => {
    const tab = window.open('', '_blank');       // va aperta subito, se no il browser la blocca
    try {
      const r = await api('POST', '/api/logs/snapshot', {});
      const url = location.origin + location.pathname + '#snap=' + r.id;
      if (tab) tab.location.href = url;
      else modal('Vista bloccata', h('p', {}, h('a', { class: 'link', href: url, target: '_blank' }, 'Apri la vista bloccata in una nuova scheda')), [{ label: 'Close' }]);
    } catch (e) { if (tab) tab.close(); showErrors(e, 'Vista non bloccata'); }
  };
  const unfreeze = () => { S.snap = null; S.logFilter = S.logApplied = ''; history.replaceState(null, '', location.pathname); document.title = TITLE; render(); };
  const range = () => snapId ? { snap: snapId } : S.logRange === 'custom' ? { from: stamp(from.value), to: stamp(to.value) } : { last: S.logRange };
  const mb = n => n > 1048576 * 1024 ? (n / 1073741824).toFixed(1) + ' GB' : (n / 1048576).toFixed(1) + ' MB';
  const draw = () => {
    const rows = logs;
    info.textContent = rows.length ? `eventi ${offset + 1} - ${offset + rows.length}${more ? ' (ce ne sono altri)' : ''}` : '0 eventi';
    info.textContent += ` - ricerca ${secs} s`;
    newer.disabled = !offset; older.disabled = !more;
    storeInfo.textContent = snapId ? '' : store.disk === false ? `Salvataggio su disco spento: solo gli ultimi ${store.recent_minutes} minuti (ora ${store.recent} eventi${store.recent_since ? ', dal ' + store.recent_since : ''}).` : store.files ? `Storico: dal ${store.oldest.slice(8, 10)}/${store.oldest.slice(5, 7)} ${store.oldest.slice(11)} - ${mb(store.bytes)} in ${store.dir}` : 'Storico su disco ancora vuoto.';
    warn.textContent = readErr ? `Errore di lettura dei log: ${readErr}` : oldRules ? 'Le regole attive usano ancora il vecchio log: fai un Commit per registrare le connessioni.' : !store.collector ? 'Attenzione: il servizio pafw-logd non sta raccogliendo i log (systemctl status pafw-logd).' : partial ? `Ricerca interrotta per tempo: controllato solo fino al ${partial}. Restringi l'intervallo.` : store.lost ? `Attenzione: ${store.lost} eventi non registrati (picco di traffico).` : '';
    body.replaceChildren(...rows.map(l => {
      const t = l.time.replace('T', ' ').slice(0, 19);
      return h('tr', { class: 'r-' + l.action }, h('td', { class: 'lv' }, h('button', { class: 'gear', title: 'Detailed Log View', onclick: () => detail(l) }, icon('search'))),
        h('td', { class: 'mono' }, click('receive_time', t.replace(/-/g, '/'), t, 'geq')),
        h('td', { title: l.in }, click('interface.src', l.in, zoneOf(l.in))), h('td', { title: l.out }, click('interface.dst', l.out, zoneOf(l.out))),
        h('td', { class: 'mono' }, click('addr.src', l.src, l.src, 'in')), h('td', {}, click('port.src', l.sport)),
        h('td', { class: 'mono' }, click('addr.dst', l.dst, l.dst, 'in')), h('td', {}, click('port.dst', l.dport)),
        h('td', {}, click('proto', protoName(l.proto).toLowerCase(), protoName(l.proto))),
        h('td', { class: 'logact ' + l.action }, click('action', l.action, h('span', { class: 'abadge ' + l.action }, icon(ACTIC[l.action] || 'ban'), ACTLOG[l.action] || l.action))), h('td', {}, click('rule', l.rule)));
    }));
    if (!rows.length) body.append(h('tr', {}, h('td', { colspan: 11, class: 'muted' }, S.logApplied || S.logRange !== '0' ? 'Nessun evento corrisponde a filtro e intervallo scelti.' : 'Nessun evento registrato.')));
  };
  const load = async () => {
    const mine = ++seq; info.textContent = 'Ricerca...';
    try {
      const r = await api('GET', '/api/logs?' + new URLSearchParams({ q: S.logApplied, ...range(), offset, limit: S.logLimit }));
      if (mine !== seq) return;
      logs = r.logs; more = r.more; store = r.store; partial = r.partial; readErr = r.error; secs = r.seconds; if (!offset) oldRules = r.old_rules; draw();
      if (r.snap) { snapInfo.textContent = `Vista bloccata: dalle ${r.snap.from.slice(11)} alle ${r.snap.to.slice(11)} del ${r.snap.to.slice(8, 10)}/${r.snap.to.slice(5, 7)}. Non si aggiorna.`; document.title = 'Bloccato ' + r.snap.to.slice(11) + ' - ' + TITLE; warn.textContent = readErr ? `Errore di lettura dei log: ${readErr}` : partial ? `Ricerca interrotta per tempo: controllato solo fino al ${partial}.` : ''; }
    } catch (e) { if (mine === seq) { info.textContent = ''; err.textContent = e.message; } }
  };
  const apply = () => {
    S.logFilter = inp.value;
    try { compileFilter(inp.value); err.textContent = ''; inp.classList.remove('bad'); }
    catch (e) { err.textContent = 'Filtro non valido: ' + e.message; inp.classList.add('bad'); return; }
    S.logApplied = inp.value; inp.classList.remove('pending'); offset = 0; return load();
  };
  const auto = h('input', { type: 'checkbox', onchange: e => { clearInterval(timer); if (e.target.checked) timer = setInterval(() => { if (!document.body.contains(body)) clearInterval(timer); else if (!offset) load(); }, 3000); } });
  const from = h('input', { type: 'datetime-local', step: 1, value: S.logFrom || '', onchange: e => { S.logFrom = e.target.value; } });
  const to = h('input', { type: 'datetime-local', step: 1, value: S.logTo || '', onchange: e => { S.logTo = e.target.value; } });
  const custom = h('span', { class: 'custom' }, h('span', {}, 'Da'), from, h('span', {}, 'a'), to, h('button', { class: 'btn', onclick: () => { offset = 0; load(); } }, 'Cerca'));
  const select = (opts, val, fn) => h('select', { onchange: e => fn(e.target.value) }, opts.map(([v, t]) => h('option', { value: v, selected: v === val ? 'selected' : null }, t)));
  custom.style.display = S.logRange === 'custom' ? '' : 'none';
  const when = select([['15', 'Last 15 Minutes'], ['60', 'Last Hour'], ['360', 'Last 6 Hrs'], ['1440', 'Last 24 Hrs'], ['2880', 'Last 48 Hrs'], ['0', 'All'], ['custom', 'Personalizzato']], S.logRange, v => {
    S.logRange = v; custom.style.display = v === 'custom' ? '' : 'none'; offset = 0; if (v !== 'custom') load();
  });
  const size = select([['100', '100 righe'], ['500', '500 righe'], ['1000', '1000 righe']], S.logLimit, v => { S.logLimit = v; offset = 0; load(); });
  const zoneOf = i => i ? ((S.cfg.zones.find(z => (z.interfaces || []).includes(i)) || {}).name || i) : '';
  const tool = (ic, name, title, fn, cls) => h('button', { class: 'btn icon ' + (cls || ''), title, 'aria-label': name, onclick: fn }, icon(ic));
  const detail = l => {
    const sec = (t, rows) => h('div', { class: 'lvbox' }, h('div', { class: 'lvt' }, t), h('div', { class: 'kv' }, rows.flatMap(([k, v]) => [h('div', { class: 'k' }, k), h('div', {}, v || '-')])));
    modal('Detailed Log View', h('div', { class: 'lvgrid' },
      sec('General', [['Receive Time', l.time.replace('T', ' ').slice(0, 19)], ['Action', h('span', { class: 'abadge ' + l.action }, icon(ACTIC[l.action] || 'ban'), ACTLOG[l.action] || l.action)], ['Rule', l.rule], ['IP Protocol', protoName(l.proto)]]),
      sec('Source', [['Address', l.src], ['Port', l.sport], ['Zone', zoneOf(l.in)], ['Interface', l.in]]),
      sec('Destination', [['Address', l.dst], ['Port', l.dport], ['Zone', zoneOf(l.out)], ['Interface', l.out]])), [{ label: 'Close' }], true);
  };
  const newer = h('button', { class: 'btn', onclick: () => { offset = Math.max(0, offset - +S.logLimit); load(); } }, '\u00ab Più recenti');
  const older = h('button', { class: 'btn', onclick: () => { offset += +S.logLimit; load(); } }, 'Più vecchi \u00bb');
  try { compileFilter(S.logApplied); } catch { S.logApplied = ''; }
  load();
  return h('div', {}, h('h2', {}, 'Traffic (log)'),
    h('div', { class: 'toolbar logfilter' }, inp,
      tool('arrow', 'Apply', 'Applica il filtro (Invio)', apply, 'go'),
      tool('x', 'Clear', 'Cancella il filtro', () => { inp.value = ''; apply(); }),
      snapId ? null : tool('refresh', 'Refresh', 'Aggiorna', () => load()),
      snapId ? null : h('button', { class: 'btn', title: 'Apre in una nuova scheda gli ultimi 15 minuti, fermi a questo momento', onclick: freeze }, icon('lock'), 'Blocca'),
      snapId ? null : h('label', {}, auto, ' auto 3s')),
    h('div', { class: 'toolbar' }, snapId ? h('b', {}, snapInfo) : h('span', {}, 'Periodo'), snapId ? h('button', { class: 'btn small', onclick: unfreeze }, 'Torna al traffico live') : null, snapId ? null : when, snapId ? null : custom, h('span', { class: 'sp' }), h('span', {}, 'Cliccando un valore aggiungi con'), h('select', { onchange: e => { join = e.target.value; } }, h('option', { value: 'and' }, 'and'), h('option', { value: 'or' }, 'or'))),
    warn,
    err,
    h('table', { class: 'grid logs' }, h('thead', {}, h('tr', {}, ['', 'Receive Time', 'From Zone', 'To Zone', 'Source', 'Src Port', 'Destination', 'To Port', 'Protocol', 'Action', 'Rule'].map(x => h('th', {}, x)))), body),
    h('div', { class: 'toolbar bottombar' }, newer, older, size, info, h('span', { class: 'sp' }), storeInfo));
};

// ---- High Availability
const HA_LABEL = { synchronized: 'Synchronized', 'not synchronized': 'Not synchronized', unreachable: 'Unreachable', unknown: 'Unknown' };
const dot = c => h('span', { class: 'hadot ' + c });
const haState = n => !n.reachable ? 'down' : n.holds_vip ? 'active' : n.role === 'spare' ? 'spare' : 'passive';
async function syncToPeer() {
  confirmBox('Inviare la configurazione di questo cluster agli altri nodi (Sync to peer)? Al nodo di riserva vanno solo NAT e rotte.', async () => {
    try {
      const r = await api('POST', '/api/cluster/sync', {});
      const bad = r.results.filter(x => !x.ok);
      modal('Sync to peer', h('div', {}, h('table', { class: 'grid' }, h('tbody', {}, r.results.map(x => h('tr', {}, h('td', {}, x.peer), h('td', {}, dot(x.ok ? 'green' : 'red'), x.ok ? 'OK' : 'Errore'), h('td', { class: 'hint' }, x.msg)))))), [{ label: 'Close' }], true);
      toast(bad.length ? 'Sync completata con errori' : 'Sync completata', bad.length ? 'err' : 'ok');
      await refreshStatus(); render();
    } catch (e) { showErrors(e, 'Sync to peer fallita'); }
  }, 'Sync');
}
function haWidget(c) {
  const txt = { green: 'Synchronized', yellow: 'Not synchronized', red: 'Peer unreachable' }[c.overall];
  return h('div', {},
    h('div', { class: 'haline' }, h('span', {}, 'Mode'), h('b', {}, 'Active-Passive')),
    h('div', { class: 'haline' }, h('span', {}, 'Running Config'), h('b', {}, dot(c.overall), txt)),
    h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Node', 'State', 'Config', 'Rules', 'Routes'].map(x => h('th', {}, x)))),
      h('tbody', {}, c.nodes.map(n => h('tr', { title: n.error || '' }, h('td', {}, n.name + (n.me ? ' (this)' : '')),
        h('td', {}, h('span', { class: 'pill ha-' + (haState(n) === 'active' && n.role === 'spare' ? 'down' : haState(n)) }, haState(n))),
        h('td', {}, dot(n.color), HA_LABEL[n.config] || n.config), h('td', {}, n.rules), h('td', {}, n.routes))))),
    h('div', { class: 'haline', style: 'margin-top:8px' }, S.page === 'dashboard' ? h('a', { class: 'link', onclick: () => go('device', 'ha') }, 'Apri High Availability') : h('span'),
      c.overall !== 'green' && c.writable && S.realRole === 'admin' && S.page === 'dashboard' ? h('button', { class: 'btn primary', onclick: syncToPeer }, icon('swap'), 'Sync to peer') : null));
}
// riquadro: titolo con ingranaggio per modificare
function panel(title, body, onEdit) {
  return h('div', { class: 'widget' }, h('div', { class: 'wt' }, title, onEdit ? h('button', { class: 'gear', title: 'Modifica ' + title, onclick: onEdit }, icon('gear')) : null), h('div', { class: 'wb' }, body));
}
function editHaSetup() {
  const cl = JSON.parse(JSON.stringify(S.cfg.settings.cluster));
  const hz = S.cfg.zones.find(z => z.name === 'HA') || { interfaces: [] };
  const list = h('div', { class: 'viprow' });
  const addVip = v => {
    const inp = h('input', { type: 'text', value: v || '', class: 'vip', placeholder: 'es. 192.168.1.10' });
    const box = h('span', { class: 'vipbox' }, inp, h('button', { class: 'btn small', title: 'Rimuovi questo VIP', onclick: () => box.remove() }, '\u00d7'));
    list.append(box);
  };
  (cl.vips && cl.vips.length ? cl.vips : ['']).forEach(addVip);
  modal('High Availability: Setup', h('div', {},
    frow('HA Interface', h('span', {}, hz.interfaces.join(', ') || '-', h('span', { class: 'muted' }, '  (si cambia in Network > Zones)'))),
    frow('Virtual IP (VIP)', h('div', {}, list, h('button', { class: 'btn small', style: 'margin-top:6px', onclick: () => addVip('') }, icon('plus'), 'Add VIP')), 'Un indirizzo per casella. Il nodo che ne ha uno e\' quello attivo.'),
    frow('HA IP dei nodi', h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Node', 'Role', 'HA IP'].map(x => h('th', {}, x)))),
      h('tbody', {}, cl.nodes.map(n => h('tr', {}, h('td', {}, n.name), h('td', {}, n.role === 'spare' ? 'spare' : n.role),
        h('td', {}, h('input', { type: 'text', value: n.ip, oninput: e => { n.ip = e.target.value.trim(); } })))))), 'Cambiare un IP qui cambia solo cio\' che il firewall lascia passare e il canale di sync: non riconfigura la scheda di rete.')),
  [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => {
    cl.vips = [...list.querySelectorAll('input.vip')].map(i => i.value.trim()).filter(Boolean);
    const bad = cl.vips.filter(v => !/^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/.test(v));
    if (bad.length) { toast('VIP non valido: ' + bad.join(', '), 'err'); return false; }
    if (await save('settings', { ...S.cfg.settings, cluster: cl })) { toast('Salvato: serve il Commit', 'ok'); render(); } else return false;
  } }]);
}
const onVip = () => ((S.cfg.settings.cluster || {}).vips || []).includes(location.hostname);
function switchHa() {
  const c = S.cluster;
  const others = c.nodes.filter(n => !n.me && n.role !== 'spare');
  const bad = !others.some(n => n.color === 'green');
  modal('Suspend local device', h('div', {},
    h('p', {}, 'Il nodo ', h('b', {}, c.me), ' viene messo in stand-by e poi riattivato, con lo script di switch del tuo cluster (', h('b', {}, 'ha-switch'), '). Il VIP passa su un altro nodo: la destinazione la sceglie Pacemaker.'),
    h('p', { class: 'muted' }, 'Vedrai ogni passaggio con il suo esito. Alla fine resti su questa pagina: con il pulsante che compare passi alla GUI del nuovo nodo attivo, senza nuovo login.'),
    bad ? h('p', { class: 'err' }, 'Attenzione: il peer non e\' sincronizzato o non risponde.') : null),
  [{ label: 'Cancel' }, { label: bad ? 'Switch comunque' : 'Switch', cls: 'danger', fn: async () => {
    try { const r = await api('POST', '/api/cluster/switch', bad ? { force: true } : {}); setTimeout(() => followSwitch(r.id), 0); }
    catch (e) { showErrors(e, 'Switch non eseguito'); }
  } }]);
}
async function followSwitch(id) {
  const head = h('div', { class: 'jobhead' }), list = h('div'), msg = h('p', {}), extra = h('div');
  modal('HA switch', h('div', {}, head, list, msg, extra), [{ label: 'Close', fn: () => { if (S.session) refreshStatus().then(() => render()).catch(() => {}); } }], true);
  const show = (sw, state) => {
    list.replaceChildren(stepList(sw.steps));
    head.replaceChildren(h('span', {}, 'Operation: ', h('b', {}, 'Suspend local device')), h('span', {}, 'Status: ', h('b', {}, state ? 'Completed' : 'Active')),
      h('span', {}, 'Result: ', h('b', { class: state === 'error' ? 'err' : state ? 'ok' : '' }, state ? (state === 'ok' ? 'Successful' : 'Failed') : 'Pending')));
  };
  // il riquadro dell'output viene creato una volta sola: aggiornandolo non si richiude e non salta
  const pre = h('pre', { class: 'diff scriptout', style: 'display:none' });
  const toggle = h('button', { class: 'btn small', style: 'display:none', onclick: () => { pre.style.display = pre.style.display ? '' : 'none'; toggle.classList.toggle('on', !pre.style.display); } }, icon('code'), 'Output dello script');
  extra.append(toggle, pre);
  const output = text => {
    if (!text) return;
    toggle.style.display = '';
    const clean = text.replace(/\u001b\[[0-9;?]*[A-Za-z]/g, '');
    if (pre.textContent === clean) return;
    const atEnd = pre.scrollTop + pre.clientHeight >= pre.scrollHeight - 30, pos = pre.scrollTop;
    pre.textContent = clean;
    pre.scrollTop = atEnd ? pre.scrollHeight : pos;
  };
  const t0 = Date.now();
  show({ steps: [] });
  while (msg.isConnected && Date.now() - t0 < 300000) {
    await new Promise(r => setTimeout(r, 700));
    let d;
    try { d = await api('GET', '/api/cluster/switch'); }
    catch (e) { if (!S.session) return; msg.textContent = 'Il nodo non risponde, riprovo...'; continue; }
    const sw = d.switch || {};
    if (sw.id !== id) continue;
    msg.textContent = ''; output(sw.output);
    if (sw.state !== 'done') { show(sw); continue; }
    if (sw.result !== 'ok') {
      show(sw, 'error'); msg.className = 'err'; msg.textContent = (sw.result === 'refused' ? 'Switch non eseguito: ' : 'Switch non completato: ') + (sw.reason || '') + (sw.moved ? '. Questo nodo non e\' piu\' quello attivo.' : '. Resti su questo nodo.');
      return;
    }
    show(sw, 'ok');
    msg.className = 'ok'; msg.textContent = `Switch completato: nodo attivo ${sw.target_name}. Quando hai finito di leggere, usa il pulsante qui sotto.`;
    // il token di accesso viene creato solo quando si preme il pulsante
    const go = h('button', { class: 'btn primary', onclick: async () => {
      go.disabled = true;
      try {
        const r = await api('POST', '/api/cluster/switch/handoff', { id });
        show({ steps: r.steps }, 'ok'); location.assign(r.url);
      } catch (e) {
        go.disabled = false;
        if (e.data && e.data.steps) show({ steps: e.data.steps }, 'ok');
        msg.className = 'warnx'; msg.textContent = `Non riesco a passarti sulla GUI di ${sw.target_name}: ${e.message}`;
      }
    } }, 'Vai alla GUI di ' + sw.target_name);
    extra.prepend(h('div', { style: 'margin-bottom:10px' }, go));
    return;
  }
  if (msg.isConnected) { msg.className = 'err'; msg.textContent = 'Nessuna risposta: controlla lo stato del cluster con pcs status.'; }
}
// High Availability: tutto in una pagina
PAGES.ha = async () => {
  if (!S.cluster || !S.cluster.enabled) return h('div', {}, h('h2', {}, 'High Availability'), emptyBox('Cluster non configurato', 'La configurazione HA viene creata dall\'installer su ogni nodo.'));
  S.cluster = await api('GET', '/api/cluster');
  const admin = S.realRole === 'admin', ro = S.session.role !== 'admin', c = S.cluster;
  const cl = S.cfg.settings.cluster;
  const hz = S.cfg.zones.find(z => z.name === 'HA') || { interfaces: [] };
  const kv = rows => h('div', { class: 'kv' }, rows.flatMap(([k, v]) => [h('div', { class: 'k' }, k), h('div', {}, v)]));
  const meNode = c.nodes.find(n => n.me) || {};
  const why = !admin ? 'Solo per amministratori.' : !meNode.holds_vip ? 'Questo nodo non e\' attivo: lo switch si lancia dalla GUI del nodo che ha il VIP.'
    : onVip() ? 'Stai usando il VIP: per lo switch apri la GUI con l\'IP del nodo.' : '';
  return h('div', {}, h('h2', {}, 'High Availability'), h('div', { class: 'widgets' },
    panel('Status', h('div', {}, haWidget(c))),
    panel('Setup', kv([['HA', 'Enabled'], ['Mode', 'Active-Passive'], ['HA Interface', hz.interfaces.join(', ') || '-'],
      ['Virtual IP (VIP)', h('div', {}, (cl.vips || []).map(v => h('div', {}, v)))],
      ...cl.nodes.map(n => [n.name, `${n.role === 'spare' ? 'spare (solo NAT e rotte)' : n.role} \u00b7 ${n.ip}`])]), ro ? null : editHaSetup),
    panel('Operational Commands', h('div', { class: 'opcmds' },
      h('button', { class: 'btn', disabled: !!why, onclick: switchHa }, icon('swap'), 'Suspend local device (switch HA)'), helpIcon(why || 'Sposta il VIP su un altro nodo con lo script di switch del cluster (ha-switch, vedi README) e mostra ogni passaggio con il suo esito.'),
      h('button', { class: 'btn', disabled: !c.writable || !admin, onclick: syncToPeer }, icon('swap'), 'Sync to peer'), helpIcon('Invia la configurazione attiva agli altri nodi.')),
    )));
};

// ---- Management (chain INPUT), a riquadri con ingranaggio
const MGMT_SVC = [['gui', 'HTTPS'], ['ssh', 'SSH'], ['ping', 'Ping']];
const svcTags = e => [e.gui ? 'HTTPS' : '', e.ssh ? 'SSH' : '', e.ping ? 'Ping' : '', e.tcp_ports ? 'tcp/' + e.tcp_ports : '', e.udp_ports ? 'udp/' + e.udp_ports : ''].filter(Boolean);
function mgmtName(taken, base) {
  base = base.replace(/[^\w.-]+/g, '-').slice(0, 40) || 'mgmt';
  let n = base, i = 2; while (taken.has(n)) n = base + '-' + i++;
  taken.add(n); return n;
}
function editIface(itf, title) {
  const list = S.cfg.settings.management || [];
  const mine = list.filter(e => (e.iface || '') === itf);
  const rows = [];
  const box = h('tbody');
  const addRow = e => {
    e = e || { sources: [], gui: true, ssh: true, ping: true, tcp_ports: '', udp_ports: '', disabled: false, comment: '' };
    const src = h('input', { type: 'text', class: 'src', value: (e.sources || []).join(', '), placeholder: 'any' });
    const cbs = {}; MGMT_SVC.forEach(([k]) => { cbs[k] = h('input', { type: 'checkbox', checked: !!e[k] }); });
    const tcp = h('input', { type: 'text', class: 'ports', value: e.tcp_ports || '' }), udp = h('input', { type: 'text', class: 'ports', value: e.udp_ports || '' });
    const com = h('input', { type: 'text', class: 'com', value: e.comment || '' });
    const on = h('input', { type: 'checkbox', checked: !e.disabled });
    const row = { orig: e, read: () => ({ sources: src.value.split(/[,\s]+/).filter(x => x && x !== 'any'), gui: cbs.gui.checked, ssh: cbs.ssh.checked, ping: cbs.ping.checked,
      tcp_ports: tcp.value.trim(), udp_ports: udp.value.trim(), comment: com.value, disabled: !on.checked }) };
    const tr = h('tr', {}, h('td', {}, src), MGMT_SVC.map(([k]) => h('td', { class: 'cb' }, cbs[k])), h('td', {}, tcp), h('td', {}, udp), h('td', {}, com), h('td', { class: 'cb' }, on),
      h('td', { class: 'cb' }, h('button', { class: 'btn small', title: 'Rimuovi', onclick: () => { rows.splice(rows.indexOf(row), 1); tr.remove(); } }, '\u00d7')));
    rows.push(row); box.append(tr);
  };
  mine.forEach(addRow); if (!mine.length) addRow();
  modal(title, h('div', {},
    h('div', { class: 'scroll' }, h('table', { class: 'grid edit' }, h('thead', {}, h('tr', {}, ['Permitted IP Addresses', 'HTTPS', 'SSH', 'Ping', 'Altre TCP', 'Altre UDP', 'Description', 'Attiva', ''].map(x => h('th', {}, x)))), box)),
    h('button', { class: 'btn', style: 'margin-top:8px', onclick: () => addRow() }, icon('plus'), 'Add'),
    helpIcon('Ogni riga dice da quali indirizzi si puo\' amministrare il firewall e con quali servizi. Scrivi IP, subnet (es. 10.50.0.32/27) o nomi di oggetti Address, separati da virgola. Campo vuoto = <b>any</b> (chiunque).')),
    [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => {
      const taken = new Set(list.filter(e => (e.iface || '') !== itf).map(e => e.name));
      const out = [];
      for (const row of rows) {
        const v = row.read();
        if (!MGMT_SVC.some(([k]) => v[k]) && !v.tcp_ports && !v.udp_ports) { toast('Ogni riga deve avere almeno un servizio', 'err'); return false; }
        const name = row.orig.name && !taken.has(row.orig.name) ? row.orig.name : mgmtName(taken, 'mgmt-' + (itf || 'any'));
        taken.add(name);
        out.push({ name, iface: itf, ...v });
      }
      // le righe delle altre interfacce restano dove sono
      const rest = list.filter(e => (e.iface || '') !== itf);
      const at = list.findIndex(e => (e.iface || '') === itf);
      const pos = at < 0 ? rest.length : list.slice(0, at).filter(e => (e.iface || '') !== itf).length;
      rest.splice(pos, 0, ...out);
      if (await save('settings', { ...S.cfg.settings, management: rest })) { toast('Salvato: serve il Commit', 'ok'); render(); } else return false;
    } }], true);
}
function editMgmtGeneral() {
  const st = S.cfg.settings, cl = st.cluster || {};
  const vip = h('input', { type: 'checkbox', checked: !!st.gui_on_vip });
  const ssh = h('input', { type: 'number', value: st.ssh_port || 22, style: 'width:100px' });
  const host = h('input', { type: 'text', value: st.hostname || '' });
  modal('General Settings', h('div', {},
    frow('Hostname (etichetta)', host),
    frow('Porta SSH del firewall', ssh),
    cl.vips && cl.vips.length ? frow('GUI dal VIP', h('label', {}, vip, ' Permetti di aprire la GUI con il VIP'), 'Spento: la GUI si apre solo con l\'IP di ciascun nodo. Il VIP continua a instradare il traffico. Vale dal Commit.') : null),
  [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => {
    const apply = async () => { if (await save('settings', { ...S.cfg.settings, hostname: host.value.trim(), ssh_port: parseInt(ssh.value || 22), gui_on_vip: vip.checked })) { toast('Salvato: serve il Commit', 'ok'); render(); return true; } return false; };
    if (!vip.checked && st.gui_on_vip && onVip()) { confirmBox('Stai usando la GUI proprio dal VIP: dopo il Commit questa pagina non rispondera\' piu\'. Dovrai aprire l\'IP del nodo. Continuare?', apply, 'Continua'); return; }
    return (await apply()) ? true : false;
  } }]);
}
PAGES.management = async () => {
  const ro = S.session.role !== 'admin'; const ifs = (await api('GET', '/api/interfaces')).interfaces;
  const st = S.cfg.settings, list = st.management || [];
  const cl = st.cluster || {};
  const kv = rows => h('div', { class: 'kv' }, rows.flatMap(([k, v]) => [h('div', { class: 'k' }, k), h('div', {}, v)]));
  const names = [...new Set([...ifs.filter(i => i.name !== 'lo').map(i => i.name), ...list.map(e => e.iface || '').filter(Boolean)])];
  const hz = S.cluster && S.cfg.zones.find(z => z.name === 'HA');
  const table = rows => rows.length ? h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Permitted IP Addresses', 'Services', 'Description'].map(x => h('th', {}, x)))),
    h('tbody', {}, rows.map(e => h('tr', { class: e.disabled ? 'off' : '' }, h('td', { class: 'mono' }, e.sources && e.sources.length ? e.sources.map(x => h('div', {}, x)) : 'any'),
      h('td', {}, svcTags(e).map(x => h('span', { class: 'tag' }, x)), e.disabled ? h('span', { class: 'muted' }, ' (disattivata)') : null), h('td', {}, e.comment || '')))))
    : h('span', { class: 'muted' }, 'Nessun accesso di amministrazione da questa interfaccia.');
  const ifPanel = (itf) => {
    const info = ifs.find(i => i.name === itf), rows = list.filter(e => (e.iface || '') === itf);
    const isHa = hz && hz.interfaces.includes(itf);
    const title = itf ? 'Management Interface ' + itf : 'Tutte le interfacce';
    const sub_ = itf ? [info ? info.addrs.join(', ') || 'senza IP' : 'interfaccia non presente', info && info.zone ? ' \u00b7 zona ' + info.zone : ''].join('') : 'valgono su qualsiasi interfaccia';
    return panel(title, h('div', {}, h('div', { class: 'muted sub' }, sub_),
      isHa ? h('div', { class: 'sub' }, h('span', { class: 'tag' }, 'HA'), ' aperta a tutte le porte tra i nodi: ' + st.cluster.nodes.map(n => n.ip).join(', ') + ' (automatica)') : null,
      table(rows)), ro ? null : () => editIface(itf, title));
  };
  const withRows = names.filter(n => list.some(e => e.iface === n));
  const empty = names.filter(n => !list.some(e => e.iface === n) && !(hz && hz.interfaces.includes(n)));
  const haOnly = names.filter(n => !list.some(e => e.iface === n) && hz && hz.interfaces.includes(n));
  return h('div', {}, h('h2', {}, 'Management'),
    h('div', { class: 'widgets' },
      panel('General Settings', kv([['Hostname', st.hostname || S.session.hostname], ['Porta GUI (HTTPS)', location.port || '443'], ['Porta SSH', String(st.ssh_port || 22)],
        ...(cl.vips && cl.vips.length ? [['GUI dal VIP', h('span', { class: 'pill ' + (st.gui_on_vip ? 'up' : 'down') }, st.gui_on_vip ? 'permessa' : 'bloccata')]] : [])]), ro ? null : editMgmtGeneral),
      list.some(e => !e.iface) ? ifPanel('') : null,
      withRows.map(ifPanel), haOnly.map(ifPanel)),
    empty.length && !ro ? h('div', { class: 'toolbar bottombar' }, h('span', {}, 'Altre interfacce senza accesso di amministrazione:'),
      empty.map(n => h('button', { class: 'btn', onclick: () => editIface(n, 'Management Interface ' + n) }, icon('plus'), n)),
      list.some(e => !e.iface) ? null : h('button', { class: 'btn', onclick: () => editIface('', 'Tutte le interfacce') }, icon('plus'), 'Tutte le interfacce')) : null,
    h('p', { class: 'hint' }, 'INPUT: quello che non e\' elencato qui viene scartato e registrato (input-default in Monitor). OUTPUT: sempre ACCEPT, verso tutto.'));
};

// ---- Policies / Security
PAGES.security = async () => {
  let since = '';
  try { const sx = await api('GET', '/api/stats'); S.hits = sx.hits || {}; since = sx.since || ''; } catch (e) { S.hits = {}; }
  const st = S.cfg.settings, rules = S.cfg.rules, ro = S.session.role !== 'admin';
  const vis = r => !S.filter || (JSON.stringify(r) + ' ' + ruleSentence(r)).toLowerCase().includes(S.filter.toLowerCase());
  const tbody = h('tbody');
  [...S.sel].forEach(id => { if (!rules.some(r => r.id === id)) S.sel.delete(id); });
  const hitOf = r => (S.hits[r.id] || { pkts: 0, bytes: 0 });
  function draw() {
    tbody.replaceChildren();
    const zl = v => !v || !v.length ? '' : v.map(x => h('div', { class: 'item-line' }, zoneBadge(x)));
    rules.forEach((r, i) => {
      if (!vis(r)) return;
      const hit = hitOf(r), unusedRow = S.unused && !r.disabled && hit.pkts === 0;
      const cb = h('input', { type: 'checkbox', checked: S.sel.has(r.id), onchange: e => { e.target.checked ? S.sel.add(r.id) : S.sel.delete(r.id); tr.classList.toggle('sel', e.target.checked); upd(); } });
      const tr = h('tr', { class: 'rule a-' + r.action + (S.sel.has(r.id) ? ' sel' : '') + (r.disabled ? ' off' : '') + (unusedRow ? ' unused' : ''), title: ruleSentence(r), ondblclick: () => !ro && editRule(r) },
        h('td', { class: 'cb' }, cb), h('td', { class: 'muted num' }, ro || S.filter ? null : h('span', { class: 'grip', title: 'Trascina per spostare la regola' }, icon('grip')), i + 1),
        h('td', {}, h('span', { class: 'ricon' }), h('span', { class: 'name', onclick: () => !ro && editRule(r) }, r.name)),
        h('td', {}, (r.tags || []).map(t => h('span', { class: 'tag' }, t))),
        h('td', {}, r.type || 'universal'),
        h('td', {}, zl(r.from)), h('td', {}, lstA(r.source)), h('td', {}, zl(r.to)), h('td', {}, lstA(r.destination)), h('td', {}, lstS(r.service)),
        h('td', {}, actPill(r.action)), hitCell(hit), lastCell(hit), h('td', {}, r.log ? h('span', { class: 'tag' }, 'log') : null));
      tr.dataset.key = r.id; tr.dataset.name = r.name; tr.setAttribute('draggable', ro || S.filter ? 'false' : 'true');
      tbody.append(tr);
    });
    if (!rules.length) tbody.append(h('tr', {}, h('td', { colspan: 14 }, emptyBox('No rules', 'Traffic between different zones is dropped by interzone-default. Add the first rule, or block a port / service.'))));
    for (const [nm, ty, act, lg, key] of [['intrazone-default', 'intrazone', st.intrazone_action, st.intrazone_log, 'intra'], ['interzone-default', 'interzone', st.interzone_action, st.interzone_log, 'inter']]) {
      tbody.append(h('tr', { class: 'default', title: 'Predefinita: vale se nessuna regola sopra corrisponde (doppio click per modificarla)', ondblclick: () => !ro && editDefault(key) },
        h('td'), h('td'), h('td', {}, nm), h('td'), h('td', {}, ty),
        h('td', {}, key === 'intra' ? '(intrazone)' : 'any'), h('td', {}, 'any'), h('td', {}, key === 'intra' ? '(intrazone)' : 'any'), h('td', {}, 'any'), h('td', {}, 'any'),
        h('td', {}, actPill(act === 'allow' ? 'allow' : 'drop')), hitCell(S.hits['default-' + key]), lastCell(S.hits['default-' + key]), h('td', {}, lg ? h('span', { class: 'tag' }, 'log') : null)));
    }
  }
  const btns = {};
  const mk = (label, fn, cls, ic) => h('button', { class: 'btn ' + (cls || ''), disabled: ro, onclick: fn }, ic ? icon(ic) : null, label);
  btns.del = mk('Delete', () => { confirmBox(`Delete ${S.sel.size} selected rule(s): ${rules.filter(r => S.sel.has(r.id)).map(r => r.name).join(', ')}?`, async () => { if (await save('rules', rules.filter(r => !S.sel.has(r.id)))) { S.sel.clear(); render(); } }, 'Delete'); }, '', 'trash');
  btns.clone = mk('Clone', async () => {
    const out = []; for (const r of rules) { out.push(r); if (S.sel.has(r.id)) { let nm = r.name + '-copy'; while (rules.concat(out).some(x => x.name === nm)) nm += '-2'; out.push({ ...JSON.parse(JSON.stringify(r)), id: '', name: nm }); } }
    if (await save('rules', out)) render();
  });
  btns.en = mk('Enable', () => toggle(false)); btns.dis = mk('Disable', () => toggle(true));
  async function toggle(v) { if (await save('rules', rules.map(r => S.sel.has(r.id) ? { ...r, disabled: v } : r))) render(); }
  const moveSel = h('select', { disabled: ro, title: 'Sposta le regole selezionate', onchange: async e => { const v = e.target.value; e.target.value = ''; if (v) await move(v); } },
    h('option', { value: '' }, 'Move'), ...[['top', 'Move Top'], ['up', 'Move Up'], ['down', 'Move Down'], ['bottom', 'Move Bottom']].map(([k, l]) => h('option', { value: k }, l)));
  async function move(dir) {
    let a = rules.slice(); const isS = r => S.sel.has(r.id);
    if (dir === 'top') a = [...a.filter(isS), ...a.filter(r => !isS(r))];
    else if (dir === 'bottom') a = [...a.filter(r => !isS(r)), ...a.filter(isS)];
    else if (dir === 'up') { for (let i = 1; i < a.length; i++) if (isS(a[i]) && !isS(a[i - 1])) [a[i - 1], a[i]] = [a[i], a[i - 1]]; }
    else { for (let i = a.length - 2; i >= 0; i--) if (isS(a[i]) && !isS(a[i + 1])) [a[i + 1], a[i]] = [a[i], a[i + 1]]; }
    await saveOrder('rules', rules, a);
  }
  sortableRows(tbody, S.sel, (keys, target, after) => saveOrder('rules', rules, moveKeys(rules, r => r.id, keys, target, after)));
  function upd() { const n = S.sel.size; btns.del.disabled = btns.clone.disabled = btns.en.disabled = btns.dis.disabled = moveSel.disabled = ro || !n; }
  upd(); draw();
  const all = h('input', { type: 'checkbox', title: 'Select all', onchange: e => { rules.filter(vis).forEach(r => e.target.checked ? S.sel.add(r.id) : S.sel.delete(r.id)); draw(); upd(); } });
  const th = (t, o) => h('th', o || {}, t);
  return h('div', {}, h('h2', {}, 'Security Policy Rules'),
    h('div', { class: 'toolbar' }, h('span', { class: 'count' }, `${rules.length} ${rules.length === 1 ? 'regola' : 'regole'}`), h('span', { class: 'sp' }), h('label', {}, h('input', { type: 'checkbox', checked: S.unused, onchange: e => { S.unused = e.target.checked; draw(); } }), 'Highlight Unused Rules'),
      h('input', { type: 'text', class: 'rulefind', placeholder: 'Filter (con il filtro attivo non si trascina)', value: S.filter, oninput: e => { S.filter = e.target.value; draw(); } }), h('button', { class: 'btn', onclick: render }, icon('refresh'), 'Refresh'), h('label', {}, autoRefresh(), 'auto 5s')),
    h('div', { class: 'tablewrap' }, h('table', { class: 'grid' }, h('thead', {},
      h('tr', {}, th(all, { rowspan: 2, class: 'cb' }), th('#', { rowspan: 2 }), th('Name', { rowspan: 2 }), th('Tags', { rowspan: 2 }), th('Type', { rowspan: 2 }), th('Source', { colspan: 2, class: 'grp' }), th('Destination', { colspan: 2, class: 'grp' }), th('Service', { rowspan: 2 }), th('Action', { rowspan: 2 }), th('Hit Count', { rowspan: 2 }), th('Last Hit', { rowspan: 2 }), th('Options', { rowspan: 2 })),
      h('tr', {}, th('Zone'), th('Address'), th('Zone'), th('Address'))), tbody)),
    h('div', { class: 'toolbar bottombar' }, mk('Add', () => editRule(null), '', 'plus'), btns.del, btns.clone, btns.en, btns.dis, moveSel, mk('Block Port / Service', () => quickBlock(), 'block', 'ban'),
      h('span', { class: 'sp' }), h('button', { class: 'btn', disabled: ro, onclick: () => confirmBox('Reset hit count and last hit of all rules?', async () => { await api('POST', '/api/stats/reset', {}); render(); }, 'Reset') }, 'Reset Rule Hit Counter')),
    h('p', { class: 'hint' }, 'Rules are evaluated top-down: the FIRST match wins. Drag a rule with the mouse to move it (selected rules move together), or use Move. Rules by port/service only: leave Zone and Address on "any" (e.g. drop tcp/23). ' +
      `Hit Count since ${since ? since.replace('T', ' ') : 'first commit'} (kept across commits and restarts; hover a row for the sentence version). Last Hit refreshes every 10 s.`));
};

function editDefault(key) {
  const st = S.cfg.settings, k = key === 'intra' ? 'intrazone' : 'interzone';
  const act = h('select', {}, [['allow', 'Permetti'], ['drop', 'Blocca']].map(([a, l]) => h('option', { value: a, selected: st[k + '_action'] === a }, l)));
  const lg = h('input', { type: 'checkbox', checked: st[k + '_log'] });
  modal(key === 'intra' ? 'Regola predefinita: traffico dentro la stessa zona' : 'Regola predefinita: traffico tra zone diverse',
    h('div', {}, h('p', { class: 'muted' }, 'Si applica solo al traffico che non corrisponde a nessuna regola della lista.'), frow('Action', act), frow('Log', h('label', {}, lg, ' registra nel log del kernel (Monitor > Traffico)'))),
    [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => { const s = { ...st, [k + '_action']: act.value, [k + '_log']: lg.checked }; if (await save('settings', s)) render(); else return false; } }]);
}

const PRESETS = [['Telnet', 'tcp/23'], ['FTP', 'tcp/21'], ['SMB / CIFS', 'tcp/445'], ['NetBIOS', 'udp/137-139'], ['RDP', 'tcp/3389'], ['SSH', 'tcp/22'], ['SNMP', 'udp/161'], ['TFTP', 'udp/69'], ['SMTP', 'tcp/25'], ['DNS', 'udp/53'], ['HTTP', 'tcp/80'], ['HTTPS', 'tcp/443'], ['Ping', 'icmp/echo-request']];

function serviceSection(pSvc) {
  const bar = h('div', { class: 'flow', style: 'margin-top:8px' }, h('span', { class: 'muted' }, 'Scorciatoie:'), ...PRESETS.map(([l, sp]) => h('button', { class: 'btn small', type: 'button', title: sp, onclick: () => pSvc.add(sp) }, l)));
  return h('div', {}, pSvc.el, bar);
}

function ruleEditorBody(r, isNew) {
  const name = h('input', { type: 'text', value: r.name, placeholder: 'es. Blocca-Telnet' }), desc = h('input', { type: 'text', value: r.description || '', placeholder: 'A cosa serve (facoltativo)' });
  const tags = h('input', { type: 'text', value: (r.tags || []).join(', '), placeholder: 'es. demo, vdi' });
  const type = h('select', {}, [['universal', 'universal: dentro e tra zone'], ['intrazone', 'intrazone: solo dentro la stessa zona'], ['interzone', 'interzone: solo tra zone diverse']].map(([t, l]) => h('option', { value: t, selected: (r.type || 'universal') === t }, l)));
  const chg = () => upd();
  const base = { any: true, anyDefault: true, onchange: chg };
  const pFrom = picker(zoneOpts, r.from, { ...base, title: 'Source Zone', head: 'Zone' }), pTo = picker(zoneOpts, r.to, { ...base, title: 'Destination Zone', head: 'Zone' });
  const pSrc = picker(addrOpts, r.source, { ...base, title: 'Source Address', head: 'Address', free: FREE_ADDR, create: NEW_ADDR });
  const pDst = picker(addrOpts, r.destination, { ...base, title: 'Destination Address', head: 'Address', free: FREE_ADDR, create: NEW_ADDR });
  const pSvc = picker(svcOpts, r.service, { ...base, title: 'Service', head: 'Service', free: 'tcp/23, udp/53, tcp/8000-8010, icmp', create: NEW_SVC });
  pSvc.add = v => { pSvc.addVal(v); };
  let act = r.action || 'allow';
  const log = h('input', { type: 'checkbox', checked: r.log }), dis = h('input', { type: 'checkbox', checked: r.disabled });
  const sentence = h('div', { class: 'sentence' });
  const actSel = h('select', { class: 'actsel', onchange: e => { act = e.target.value; upd(); } }, ['allow', 'drop', 'reject'].map(a => h('option', { value: a, selected: act === a }, ACTCARD[a])));
  const actHint = h('div', { class: 'acthint' });
  function cur() { return { from: pFrom.peek(), to: pTo.peek(), source: pSrc.peek(), destination: pDst.peek(), service: pSvc.peek(), action: act }; }
  function upd() {
    const c = cur(); sentence.className = 'sentence ' + (act === 'allow' ? 'allow' : 'drop');
    const anyAll = c.service.includes('any') && c.source.includes('any') && c.destination.includes('any') && c.from.includes('any') && c.to.includes('any');
    sentence.replaceChildren(...[h('b', {}, ruleSentence(c)), anyAll ? h('div', { class: 'err' }, act === 'allow' ? 'Attenzione: regola any - any, lascia passare TUTTO tra tutte le zone, anche da Untrust verso Trust.' : 'Attenzione: cosi\' blocchi TUTTO il traffico tra le zone.') : null].filter(Boolean));
    actHint.replaceChildren(actPill(act), ' ', ACT[act][1]);
  }
  upd();
  const two = (a, b) => h('div', { class: 'panes2' }, a, b);
  const body = h('div', { class: 'ruledlg' }, tabbed([
    ['General', h('div', {}, frow('Name', name), frow('Rule Type', type), frow('Description', desc), frow('Tags', tags), frow('Disabled', h('label', {}, dis, ' la regola resta in lista ma non e\' applicata')))],
    ['Source', two(pFrom.el, pSrc.el)],
    ['Destination', two(pTo.el, pDst.el)],
    ['Service', serviceSection(pSvc)],
    ['Actions', h('div', { class: 'panes2' },
      h('fieldset', {}, h('legend', {}, 'Action Setting'), frow('Action', actSel), actHint),
      h('fieldset', {}, h('legend', {}, 'Log Setting'), h('label', {}, log, ' Log at Session Start'), h('div', { class: 'hint' }, 'La prima connessione compare in Monitor > Traffic.')))],
  ]), sentence);
  return { el: body, lists: () => [['Source Zone', pFrom.get()], ['Source Address', pSrc.get()], ['Destination Zone', pTo.get()], ['Destination Address', pDst.get()], ['Service', pSvc.get()]],
    get: () => ({ ...r, name: name.value.trim(), description: desc.value, type: type.value, tags: tags.value.split(',').map(x => x.trim()).filter(Boolean), from: pFrom.get(), to: pTo.get(), source: pSrc.get(), destination: pDst.get(), service: pSvc.get(), action: act, log: log.checked, disabled: dis.checked }) };
}

function editRule(r) {
  const isNew = !r; r = r || { name: '', description: '', tags: [], type: 'universal', from: ['any'], source: ['any'], to: ['any'], destination: ['any'], service: ['any'], action: 'allow', log: false, disabled: false };
  const f = ruleEditorBody(r, isNew);
  modal('Security Policy Rule', f.el, [{ label: 'OK', cls: 'primary', fn: async () => {
      const nr = f.get();
      if (!nr.name) { toast('Dai un nome alla regola', 'err'); return false; }
      if (emptyList(f.lists())) return false;
      const rules = isNew ? [...S.cfg.rules, nr] : S.cfg.rules.map(x => x.id === r.id ? nr : x);
      if (await save('rules', rules)) render(); else return false;
    }
  }, { label: 'Cancel' }], true);
}

function quickBlock() {
  const proto = h('select', {}, [['tcp', 'TCP'], ['udp', 'UDP'], ['tcpudp', 'TCP e UDP'], ['icmp', 'ICMP (ping e simili)'], ['other', 'Altro protocollo IP (gre, esp, vrrp, numero)']].map(([v, l]) => h('option', { value: v }, l)));
  const ports = h('input', { type: 'text', placeholder: 'es. 23   |   80,443   |   8000-8010   (vuoto = tutte le porte)' });
  const other = h('input', { type: 'text', placeholder: 'es. gre   oppure   47' });
  const icmpT = h('select', {}, [['', 'tutti i tipi ICMP'], ['echo-request', 'solo ping (echo-request)'], ['echo-reply', 'risposte al ping (echo-reply)']].map(([v, l]) => h('option', { value: v }, l)));
  const rPorts = frow('Porte', ports, 'Una o piu\' porte separate da virgola, oppure un intervallo.'), rOther = frow('Protocol', other), rIcmp = frow('Tipo ICMP', icmpT);
  const pFrom = picker(zoneOpts, ['any'], { any: true, anyDefault: true, head: 'Zone', onchange: upd }), pTo = picker(zoneOpts, ['any'], { any: true, anyDefault: true, head: 'Zone', onchange: upd });
  const pSrc = picker(addrOpts, ['any'], { any: true, anyDefault: true, head: 'Address', free: FREE_ADDR, create: NEW_ADDR, onchange: upd });
  const pDst = picker(addrOpts, ['any'], { any: true, anyDefault: true, head: 'Address', free: FREE_ADDR, create: NEW_ADDR, onchange: upd });
  let act = 'drop'; const log = h('input', { type: 'checkbox' });
  const pos = h('select', {}, [['top', 'In cima alla lista (consigliato: vale prima delle regole che permettono)'], ['bottom', 'In fondo alla lista']].map(([v, l]) => h('option', { value: v }, l)));
  const name = h('input', { type: 'text' }); let nameTouched = false; name.addEventListener('input', () => { nameTouched = true; });
  const sentence = h('div', { class: 'sentence drop' });
  const actBox = h('div', { class: 'choice', style: 'grid-template-columns:1fr 1fr' });
  const drawAct = () => actBox.replaceChildren(...['drop', 'reject'].map(a => h('label', { class: (act === a ? 'on ' : '') + a, onclick: () => { act = a; drawAct(); upd(); } }, h('b', {}, ACT[a][0]), h('span', {}, ACT[a][1]))));
  const presetBar = h('div', { class: 'flow' }, ...PRESETS.filter(p => !p[1].startsWith('icmp')).map(([l, sp]) => h('button', { class: 'btn small', type: 'button', title: sp, onclick: () => { const [p, pt] = sp.split('/'); proto.value = p; ports.value = pt; upd(); } }, l)),
    h('button', { class: 'btn small', type: 'button', onclick: () => { proto.value = 'icmp'; icmpT.value = 'echo-request'; upd(); } }, 'Ping'));
  function specs() {
    const p = proto.value, pt = ports.value.trim().replace(/\s+/g, '');
    if (p === 'tcp' || p === 'udp') return [pt ? p + '/' + pt : p];
    if (p === 'tcpudp') return [pt ? 'tcp/' + pt : 'tcp', pt ? 'udp/' + pt : 'udp'];
    if (p === 'icmp') return [icmpT.value ? 'icmp/' + icmpT.value : 'icmp'];
    return [other.value.trim() ? 'proto/' + other.value.trim() : ''];
  }
  function upd() {
    const p = proto.value; rPorts.style.display = (p === 'tcp' || p === 'udp' || p === 'tcpudp') ? '' : 'none'; rOther.style.display = p === 'other' ? '' : 'none'; rIcmp.style.display = p === 'icmp' ? '' : 'none';
    const sp = specs(), c = { from: pFrom.peek(), to: pTo.peek(), source: pSrc.peek(), destination: pDst.peek(), service: sp.filter(Boolean), action: act };
    if (!nameTouched) name.value = (act === 'drop' ? 'Blocca-' : 'Rifiuta-') + (sp.filter(Boolean).join('+').replace(/\//g, '-') || 'servizio');
    sentence.className = 'sentence ' + (act === 'allow' ? 'allow' : 'drop'); sentence.replaceChildren(h('b', {}, ruleSentence(c)));
  }
  [proto, ports, other, icmpT].forEach(e => e.addEventListener('input', upd));
  drawAct(); upd();
  const body = h('div', {}, h('p', { class: 'muted', style: 'margin-top:0' }, 'Crea in un colpo solo una regola che blocca una porta o un servizio, senza dover indicare indirizzi IP. Lascia "qualsiasi" dove non serve restringere.'),
    sentence, h('div', { class: 'fsec' }, '1. Cosa bloccare'), frow('Protocol', proto), rPorts, rOther, rIcmp, frow('Scorciatoie', presetBar),
    h('div', { class: 'fsec' }, '2. Dove (facoltativo)'), h('div', { class: 'cols2' }, h('div', {}, h('b', {}, 'Da (origine)'), frow('Zone', pFrom.el), frow('Address', pSrc.el)), h('div', {}, h('b', {}, 'Verso (destinazione)'), frow('Zone', pTo.el), frow('Address', pDst.el))),
    h('div', { class: 'fsec' }, '3. Come'), actBox, frow('Registra nel log', h('label', {}, log, ' scrivi nel log del kernel i tentativi bloccati')), frow('Posizione', pos), frow('Nome regola', name));
  modal('Block Port / Service', body, [{ label: 'Create Block Rule', cls: 'danger', fn: async () => {
      const sp = specs().filter(Boolean); if (!sp.length) { toast('Indica quale protocollo o porta bloccare', 'err'); return false; }
      if (!name.value.trim()) { toast('Serve un nome', 'err'); return false; }
      if (emptyList([['Source Zone', pFrom.get()], ['Source Address', pSrc.get()], ['Destination Zone', pTo.get()], ['Destination Address', pDst.get()]])) return false;
      let nm = name.value.trim(); const used = new Set(S.cfg.rules.map(x => x.name)); let k = 1; const base = nm; while (used.has(nm)) nm = base + '-' + (++k);
      const nr = { name: nm, description: 'creata con "Blocca porta / servizio"', tags: [], type: 'universal', from: pFrom.get(), to: pTo.get(), source: pSrc.get(), destination: pDst.get(), service: sp, action: act, log: log.checked, disabled: false };
      const rules = pos.value === 'top' ? [nr, ...S.cfg.rules] : [...S.cfg.rules, nr];
      if (await save('rules', rules)) { toast('Regola creata. Premi Commit per applicarla.', 'ok'); render(); } else return false;
    }
  }, { label: 'Cancel' }], true);
}

// ---- Objects (CRUD generico)
const SCHEMAS = {
  addresses: { title: 'Indirizzi', singular: 'indirizzo', cols: [['Name', o => o.name], ['Type', o => o.type === 'ip-range' ? 'intervallo' : 'IP / rete'], ['Address', o => h('span', { class: 'mono' }, o.value)], ['Description', o => o.description]],
    fields: () => [{ k: 'name', l: 'Name', t: 'text', edit: false }, { k: 'type', l: 'Type', t: 'select', o: ['ip-netmask', 'ip-range'] }, { k: 'value', l: 'Address', t: 'text', hint: 'IP/rete CIDR (10.100.0.0/24) oppure range (10.0.0.1-10.0.0.20)' }, { k: 'description', l: 'Description', t: 'text' }], blank: { type: 'ip-netmask', value: '', description: '' } },
  address_groups: { title: 'Gruppi di indirizzi', singular: 'gruppo di indirizzi', cols: [['Name', o => o.name], ['Members', o => lst(o.members)], ['Description', o => o.description]],
    fields: o => [{ k: 'name', l: 'Name', t: 'text', edit: false }, { k: 'members', l: 'Members', t: 'multi', o: () => addrOpts().filter(x => !o || x.v !== o.name) }, { k: 'description', l: 'Description', t: 'text' }], blank: { members: [], description: '' } },
  services: { title: 'Servizi / porte', singular: 'servizio', cols: [['Name', o => o.name], ['Protocol', o => o.protocol], ['Source Port', o => o.sport || '-'], ['Destination Port / Type', o => o.protocol === 'icmp' ? (o.icmp_type || 'any') : o.protocol === 'other' ? o.proto : (o.dport || 'any')], ['Description', o => o.description]],
    fields: () => [{ k: 'name', l: 'Name', t: 'text', edit: false }, { k: 'protocol', l: 'Protocol', t: 'select', o: ['tcp', 'udp', 'icmp', 'other'] },
      { k: 'dport', l: 'Destination Port', t: 'text', when: ['tcp', 'udp'], hint: 'es. 443  |  80,8080  |  8000-8010' }, { k: 'sport', l: 'Source Port', t: 'text', when: ['tcp', 'udp'], hint: 'di solito vuoto' },
      { k: 'icmp_type', l: 'ICMP type', t: 'text', when: ['icmp'], hint: 'es. echo-request (vuoto = tutti)' }, { k: 'proto', l: 'Protocollo IP', t: 'text', when: ['other'], hint: 'nome o numero: vrrp, gre, 47...' }, { k: 'description', l: 'Description', t: 'text' }],
    blank: { protocol: 'tcp', dport: '', sport: '', icmp_type: '', proto: '', description: '' } },
  service_groups: { title: 'Gruppi di servizi', singular: 'gruppo di servizi', cols: [['Name', o => o.name], ['Members', o => lst(o.members)], ['Description', o => o.description]],
    fields: o => [{ k: 'name', l: 'Name', t: 'text', edit: false }, { k: 'members', l: 'Members', t: 'multi', o: () => svcOpts().filter(x => !o || x.v !== o.name) }, { k: 'description', l: 'Description', t: 'text' }], blank: { members: [], description: '' } },
};

function buildForm(fields, vals, isNew) {
  const ctl = {}, rows = {};
  const out = h('div');
  for (const f of fields) {
    let c;
    if (f.t === 'select') c = h('select', { onchange: sync }, f.o.map(o => h('option', { value: o, selected: vals[f.k] === o }, o)));
    else if (f.t === 'multi') { c = picker(f.o, vals[f.k] || [], { head: f.l }); }
    else if (f.t === 'bool') c = h('input', { type: 'checkbox', checked: !!vals[f.k] });
    else c = h('input', { type: 'text', value: vals[f.k] == null ? '' : vals[f.k], disabled: f.edit === false && !isNew });
    ctl[f.k] = c;
    rows[f.k] = frow(f.l, c.el || c, f.hint); out.append(rows[f.k]);
  }
  function sync() { const p = ctl.protocol && ctl.protocol.value; for (const f of fields) if (f.when) rows[f.k].style.display = f.when.includes(p) ? '' : 'none'; }
  sync();
  const get = () => { const o = {}; for (const f of fields) { const c = ctl[f.k]; o[f.k] = f.t === 'multi' ? c.get() : f.t === 'bool' ? c.checked : c.value.trim(); } return o; };
  return { el: out, get };
}

function pageObjects(kind) {
  return async () => {
    const sc = SCHEMAS[kind], list = S.cfg[kind], ro = S.session.role !== 'admin';
    const edit = o => {
      const isNew = !o; const form = buildForm(sc.fields(o), o || { ...sc.blank }, isNew);
      modal((isNew ? 'Nuovo: ' : 'Modifica: ') + sc.singular, form.el, [{ label: 'Cancel' }, {
        label: 'OK', cls: 'primary', fn: async () => {
          const v = form.get(); const obj = isNew ? { ...sc.blank, ...v } : { ...o, ...v, name: o.name };
          if (kind === 'services') cleanService(obj);
          const data = isNew ? [...list, obj] : list.map(x => x.name === o.name ? obj : x);
          if (await save(kind, data)) render(); else return false;
        }
      }]);
    };
    const kindR = kind.startsWith('address') ? 'address' : 'service';
    const cols = sc.cols.map(([l, f]) => [l, l === 'Name' ? (o => ro ? o.name : nameLink(o.name, () => edit(o))) : f]);
    return h('div', {}, h('h2', {}, sc.title), gridTable({ id: kind, rows: list, key: o => o.name, cols, open: o => !ro && edit(o), actions: ro ? [] : [
      { label: 'Add', icon: 'plus', always: true, fn: () => edit(null) },
      { label: 'Delete', icon: 'trash', fn: ch => confirmBox(`Eliminare ${ch.map(o => o.name).join(', ')}?`, async () => { const gone = new Set(ch.map(o => o.name)); if (await save(kind, list.filter(x => !gone.has(x.name)))) render(); }, 'Delete') },
      { label: 'Clone', fn: async ch => { const out = list.slice(); ch.forEach(o => out.push({ ...o, name: copyName(out, o.name) })); if (await save(kind, out)) render(); } },
      { label: 'Rename', icon: 'edit', one: true, fn: ch => renameBox(kindR, ch[0].name, sc.singular) }] }),
      h('p', { class: 'hint' }, 'Clic sul nome per modificare. Per cambiare il nome usa Rename: aggiorna da solo tutti i riferimenti. Un oggetto usato in una regola non puo\' essere eliminato.'));
  };
}
['addresses', 'address_groups', 'services', 'service_groups'].forEach(k => { PAGES[k] = pageObjects(k); });

// ---- Network / Zones
PAGES.zones = async () => {
  const ro = S.session.role !== 'admin'; const ifs = (await api('GET', '/api/interfaces')).interfaces;
  const edit = z => {
    const isNew = !z; z = z || { name: '', interfaces: [], mgmt: { ssh: false, gui: false, icmp: false, sources: [] }, description: '' };
    const isHa = !!(S.cluster && z.name === 'HA');
    const name = h('input', { type: 'text', value: z.name, disabled: !isNew });
    const itf = h('input', { type: 'text', value: z.interfaces.join(', '), placeholder: 'eth0, eth1' });
    const desc = h('input', { type: 'text', value: z.description || '' });
    modal(isNew ? 'Nuova zona' : 'Zona: ' + z.name, h('div', {}, frow('Name', name), frow('Type', h('span', {}, 'layer3')),
      frow('Interfacce', itf, 'Separate da virgola. Disponibili: ' + ifs.map(i => i.name).join(', ')),
      isHa ? h('div', { class: 'hint' }, 'Zona obbligatoria del cluster: deve avere almeno un\'interfaccia fisica. Tra i nodi passa qualsiasi porta e protocollo.') : h('div', { class: 'hint' }, 'L\'accesso al firewall stesso si configura in Device > Management.'), frow('Description', desc)),
    [{ label: 'Cancel' }, {
      label: 'OK', cls: 'primary', fn: async () => {
        const nz = { name: name.value.trim(), type: 'layer3', interfaces: itf.value.split(/[,\s]+/).filter(Boolean), description: desc.value,
          mgmt: z.mgmt || {} };
        const data = isNew ? [...S.cfg.zones, nz] : S.cfg.zones.map(x => x.name === z.name ? nz : x);
        if (await save('zones', data)) render(); else return false;
      }
    }]);
  };
  const isHaZ = z => !!(S.cluster && z.name === 'HA');
  return h('div', {}, h('h2', {}, 'Zone'), gridTable({ id: 'zones', rows: S.cfg.zones, key: z => z.name, open: z => !ro && edit(z),
    cols: [['Zone', z => h('span', { onclick: () => !ro && edit(z), class: ro ? '' : 'name' }, z.name, isHaZ(z) ? h('span', { class: 'tag', style: 'margin-left:6px' }, 'obbligatoria') : null)], ['Type', () => 'layer3'], ['Interfacce', z => lst(z.interfaces)], ['Description', z => z.description]],
    actions: ro ? [] : [{ label: 'Add', icon: 'plus', always: true, fn: () => edit(null) },
      { label: 'Delete', icon: 'trash', allow: ch => !ch.some(isHaZ), fn: ch => confirmBox(`Eliminare la zona ${ch.map(z => z.name).join(', ')}?`, async () => { const gone = new Set(ch.map(z => z.name)); if (await save('zones', S.cfg.zones.filter(x => !gone.has(x.name)))) render(); }, 'Delete') },
      { label: 'Rename', icon: 'edit', one: true, allow: ch => !ch.some(isHaZ), fn: ch => renameBox('zone', ch[0].name, 'zona') }] }));
};

// tabella di routing in forma leggibile (parsing di "ip -4 route show"); pulsante "ip r" per vedere l'output grezzo
function parseRoutes(txt) {
  return (txt || '').split('\n').map(l => l.trim()).filter(Boolean).map(l => {
    const t = l.split(/\s+/), o = { raw: l, dest: t[0] === 'default' ? 'default' : t[0] };
    for (let i = 1; i < t.length; i++) if (['via', 'dev', 'proto', 'scope', 'src', 'metric', 'table'].includes(t[i])) o[t[i]] = t[++i];
    if (/^(blackhole|unreachable|prohibit)$/.test(t[0])) { o.dest = t[1] || '?'; o.kind = t[0]; }
    return o;
  });
}
function routingTable(txt) {
  const rows = parseRoutes(txt), mine = S.cfg.routes || [];
  const norm = d => d === 'default' ? 'default' : (d.includes('/') ? d : d + '/32');
  const isMine = r => mine.some(m => !m.disabled && norm(m.destination) === norm(r.dest) && (m.gateway || '') === (r.via || '') && (!m.interface || m.interface === r.dev));
  const kind = r => r.kind ? r.kind : r.via ? 'Static' : r.proto === 'kernel' ? 'Connected' : r.proto === 'dhcp' ? 'DHCP' : r.proto || 'Other';
  let showRaw = false;
  const box = h('div', {});
  const draw = () => {
    box.replaceChildren(
      h('div', { class: 'toolbar', style: 'margin-top:14px;border-top:1px solid var(--line)' }, h('b', {}, 'Routing table (this node)'), h('span', { class: 'sp' }),
        h('button', { class: 'btn', title: 'Mostra/nasconde l\'output del comando: ip -4 route show', onclick: () => { showRaw = !showRaw; draw(); } }, icon('code'), showRaw ? 'Back to table' : 'ip r')),
      showRaw ? h('pre', { class: 'diff', style: 'margin:0 12px 12px' }, '$ ip -4 route show\n' + (txt || '(non disponibile)'))
        : !rows.length ? emptyBox('Routing table not available', 'Il comando ip non ha restituito rotte.')
          : h('div', { class: 'tablewrap' }, h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Destination', 'Next Hop', 'Interface', 'Metric', 'Type', 'Source IP', 'Managed by'].map(x => h('th', {}, x)))),
            h('tbody', {}, rows.map(r => h('tr', {}, h('td', { class: 'mono' }, r.dest === 'default' ? h('span', {}, h('b', {}, 'default'), ' (0.0.0.0/0)') : r.dest),
              h('td', { class: 'mono' }, r.via || h('span', { class: 'muted' }, r.kind ? r.kind : 'directly connected')), h('td', {}, r.dev || '-'),
              h('td', {}, r.metric || '-'), h('td', {}, kind(r)), h('td', { class: 'mono' }, r.src || '-'),
              h('td', {}, isMine(r) ? h('span', { class: 'tag' }, 'this GUI') : h('span', { class: 'muted' }, 'system'))))))));
  };
  draw();
  return box;
}

// ---- Rete / Rotte statiche
PAGES.routes = async () => {
  const ro = S.session.role !== 'admin'; const ifs = (await api('GET', '/api/interfaces')).interfaces;
  const peers = S.cluster && S.cluster.enabled ? S.cluster.nodes.filter(n => !n.me).map(n => n.name) : (S.cfg.settings.peers || []).filter(p => !p.disabled && !p.reserve).map(p => p.name);
  let live = ''; try { live = (await api('GET', '/api/routes/live')).routes || ''; } catch (e) { }
  const edit = r => {
    const isNew = !r; r = r || { name: '', destination: '', gateway: '', interface: '', metric: '', disabled: false, description: '' };
    const name = h('input', { type: 'text', value: r.name, placeholder: 'es. Verso-sede-remota' });
    const dest = h('input', { type: 'text', value: r.destination, placeholder: 'es. 10.20.0.0/16   oppure   default' });
    const gw = h('input', { type: 'text', value: r.gateway, placeholder: 'es. 192.168.1.254' });
    const dev = h('select', {}, h('option', { value: '' }, '(automatica: la sceglie il sistema dal gateway)'), ifs.map(i => h('option', { value: i.name, selected: r.interface === i.name }, i.name + (i.addrs.length ? '  (' + i.addrs[0] + ')' : ''))));
    const met = h('input', { type: 'text', value: r.metric, placeholder: 'vuoto = default', style: 'width:140px' });
    const dis = h('input', { type: 'checkbox', checked: r.disabled });
    const desc = h('input', { type: 'text', value: r.description || '', placeholder: 'A cosa serve' });
    const sum = h('div', { class: 'sentence' });
    const upd = () => {
      const d = dest.value.trim() || '…', g = gw.value.trim(), i = dev.value;
      sum.textContent = `I pacchetti verso ${d === 'default' ? 'qualsiasi rete non nota (rotta predefinita)' : d} escono ${g ? 'passando dal gateway ' + g : ''}${i ? (g ? ' ' : '') + "dall'interfaccia " + i : ''}${met.value.trim() ? ', metrica ' + met.value.trim() : ''}.`;
    };
    [dest, gw, met].forEach(x => x.addEventListener('input', upd)); dev.addEventListener('change', upd); upd();
    modal(isNew ? 'Add' : 'Rotta statica: ' + r.name, h('div', {}, sum, frow('Name', name), frow('Rete di destinazione', dest, 'Una rete (10.20.0.0/16), un singolo IP (10.20.0.5) oppure la parola default per la rotta predefinita'),
      frow('Gateway (next hop)', gw, 'Indirizzo del router a cui inviare i pacchetti. Deve essere raggiungibile direttamente da questo nodo. Puo\' restare vuoto solo se scegli l\'interfaccia'),
      frow('Interfaccia di uscita', dev, 'Facoltativa'), frow('Metric', met, 'Priorita\': tra due rotte verso la stessa rete vince la metrica piu\' bassa (utile per un percorso di backup)'),
      frow('Description', desc), frow('Status', h('label', {}, dis, ' Disabilitata (resta in elenco ma non viene applicata)')),
      peers.length ? h('div', { class: 'hint' }, 'Al commit la rotta viene applicata su questo nodo e inviata anche a: ' + peers.join(', ') + (S.cluster ? '. Il nodo di riserva riceve rotte e NAT, mai regole di filtro.' : '. Il nodo di riserva non riceve nulla.')) : h('div', { class: 'hint' }, 'Nessun nodo peer configurato: la rotta viene applicata solo su questo nodo.')),
    [{ label: 'Cancel' }, {
      label: 'OK', cls: 'primary', fn: async () => {
        const nr = { name: name.value.trim(), destination: dest.value.trim(), gateway: gw.value.trim(), interface: dev.value, metric: met.value.trim(), disabled: dis.checked, description: desc.value };
        const data = isNew ? [...S.cfg.routes, nr] : S.cfg.routes.map(x => x.name === r.name ? nr : x);
        if (await save('routes', data)) render(); else return false;
      }
    }]);
  };
  const setOff = async (ch, v) => { const names = new Set(ch.map(x => x.name)); if (await save('routes', S.cfg.routes.map(x => names.has(x.name) ? { ...x, disabled: v } : x))) render(); };
  return h('div', {}, h('h2', {}, 'Static Routes'),
    gridTable({ id: 'routes', rows: S.cfg.routes, key: r => r.name, open: r => !ro && edit(r), rowClass: r => r.disabled ? 'off' : '', empty: 'Nessuna rotta statica: usa Add.',
      cols: [['Name', r => ro ? r.name : nameLink(r.name, () => edit(r))], ['Destination', r => r.destination === 'default' ? h('span', { class: 'tag' }, 'default') : r.destination, { class: 'mono' }], ['Next Hop', r => r.gateway || '-', { class: 'mono' }],
        ['Interface', r => r.interface || 'auto'], ['Metric', r => r.metric === '' ? 'default' : r.metric], ['Status', r => h('span', { class: 'pill ' + (r.disabled ? 'down' : 'up') }, r.disabled ? 'disabilitata' : 'attiva')], ['Description', r => r.description]],
      actions: ro ? [] : [{ label: 'Add', icon: 'plus', always: true, fn: () => edit(null) },
        { label: 'Delete', icon: 'trash', fn: ch => confirmBox(`Eliminare ${ch.map(r => r.name).join(', ')}? Le rotte verranno rimosse dal sistema al prossimo commit.`, async () => { const gone = new Set(ch.map(r => r.name)); if (await save('routes', S.cfg.routes.filter(x => !gone.has(x.name)))) render(); }, 'Delete') },
        { label: 'Clone', fn: async ch => { const out = S.cfg.routes.slice(); ch.forEach(r => out.push({ ...r, name: copyName(out, r.name), disabled: true })); if (await save('routes', out)) render(); } },
        { label: 'Enable', fn: ch => setOff(ch, false) }, { label: 'Disable', fn: ch => setOff(ch, true) }] }),
    routingTable(live),
    h('p', { class: 'hint' }, 'Pafw gestisce solo le rotte create in questa pagina: le altre rotte del sistema (reti collegate, rotte di NetworkManager, VIP) non vengono mai toccate o rimosse.'));
};

// ---- Network / Interfaces
PAGES.interfaces = async () => {
  const ro = S.session.role !== 'admin'; const ifs = (await api('GET', '/api/interfaces')).interfaces;
  const assign = async (name, zone) => {
    const zones = S.cfg.zones.map(z => ({ ...z, interfaces: z.interfaces.filter(i => i !== name) }));
    if (zone) zones.find(z => z.name === zone).interfaces.push(name);
    if (await save('zones', zones)) render();
  };
  return h('div', {}, h('h2', {}, 'Interfaces'),
    gridTable({ id: 'interfaces', rows: ifs, key: i => i.name, select: false,
      cols: [['Interface', i => i.name], ['Status', i => h('span', { class: 'pill ' + (i.state === 'up' ? 'up' : 'down') }, i.state)], ['MAC', i => i.mac, { class: 'mono' }], ['MTU', i => i.mtu], ['Indirizzi IP', i => i.addrs.join(', ') || '-', { class: 'mono' }],
        ['Zone', i => h('select', { disabled: ro, onchange: e => assign(i.name, e.target.value) }, h('option', { value: '' }, '(nessuna zona)'), S.cfg.zones.map(z => h('option', { value: z.name, selected: i.zone === z.name }, z.name)))]] }),
    h('p', { class: 'hint' }, 'Le interfacce senza zona non possono fare forwarding (il traffico viene scartato). Gli indirizzi IP si configurano a livello OS (NetworkManager/Pacemaker per i VIP): questa GUI gestisce solo il filtraggio.'));
};

// ---- Device / Setup: riquadri con ingranaggio; OK salva in bozza, poi Commit
PAGES.setup = async () => {
  const ro = S.session.role !== 'admin', cur = S.cfg.settings;
  const kv = rows => h('div', { class: 'kv' }, rows.flatMap(([k, v]) => [h('div', { class: 'k' }, k), h('div', {}, v)]));
  const yn = v => h('span', { class: 'pill ' + (v ? 'up' : 'down') }, v ? 'si' : 'no');
  // apre una finestra su una copia delle impostazioni
  const dialog = (title, build, wide, done) => () => {
    const st = JSON.parse(JSON.stringify(S.cfg.settings));
    modal(title, build(st), [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => { if (done) done(st); if (await save('settings', st)) { toast('Salvato: serve il Commit', 'ok'); render(); } else return false; } }], wide);
  };
  const inp = (st, k, o) => h('input', { type: o && o.num ? 'number' : 'text', value: st[k], oninput: e => { st[k] = o && o.num ? parseInt(e.target.value || 0) : e.target.value; } });
  const act = (st, k) => h('select', { onchange: e => { st[k] = e.target.value; } }, ['allow', 'drop'].map(a => h('option', { value: a, selected: st[k] === a }, a)));
  const chk = (st, k, dflt) => h('input', { type: 'checkbox', checked: st[k] === undefined ? dflt : !!st[k], onchange: e => { st[k] = e.target.checked; } });
  const raw = (st, k) => h('textarea', { rows: 6, spellcheck: 'false', oninput: e => { st[k] = e.target.value; } }, st[k] || '');
  const rowIn = (obj, k, ph, w) => h('input', { type: 'text', value: obj[k] || '', placeholder: ph, style: `width:${w}px`, oninput: e => { obj[k] = e.target.value; } });
  const editable = (arr, cols, blank) => {
    const body = h('tbody');
    const draw = () => body.replaceChildren(...arr.map((a, i) => h('tr', {}, cols.map(c => h('td', {}, c[1](a))), h('td', { class: 'cb' }, h('button', { class: 'btn small', title: 'Rimuovi', onclick: () => { arr.splice(i, 1); draw(); } }, '\u00d7')))));
    draw();
    return h('div', {}, h('div', { class: 'scroll' }, h('table', { class: 'grid edit' }, h('thead', {}, h('tr', {}, [...cols.map(c => c[0]), ''].map(x => h('th', {}, x)))), body)),
      h('button', { class: 'btn', style: 'margin-top:8px', onclick: () => { arr.push({ ...blank }); draw(); } }, icon('plus'), 'Add'));
  };
  const rawCount = ['raw_input', 'raw_forward', 'raw_nat'].map(k => (cur[k] || '').split('\n').filter(x => x.trim() && !x.trim().startsWith('#')).length);
  const peers = cur.peers || [];
  const ls = await api('GET', '/api/logstore');
  return h('div', {}, h('h2', {}, 'Setup'), h('div', { class: 'widgets' },
    panel('Default Rules and Logging', kv([['intrazone-default', actPill(cur.intrazone_action)], ['Log intrazone', yn(cur.intrazone_log)], ['interzone-default', actPill(cur.interzone_action)], ['Log interzone', yn(cur.interzone_log)]]),
      ro ? null : dialog('Default Rules and Logging', st => h('div', {}, frow('intrazone-default', act(st, 'intrazone_action')), frow('Log intrazone', chk(st, 'intrazone_log')), frow('interzone-default', act(st, 'interzone_action')), frow('Log interzone', chk(st, 'interzone_log'))))),
    panel('Logging and Reporting Settings', kv([['Salva i log su disco', yn(cur.log_store !== false)], ['Registra tutte le connessioni', yn(cur.log_all)], ['Giorni di log da tenere', cur.log_days + ' giorni'], ['Spazio massimo su disco', cur.log_max_mb + ' MB'], ['Occupato ora (questo nodo)', ls.files ? (ls.bytes / 1048576).toFixed(1) + ' MB' : 'ancora nulla'], ['Cartella', ls.dir || '-'], ['Spazio libero sul disco', ls.free_mb == null ? '-' : (ls.free_mb / 1024).toFixed(1) + ' GB'], ['Raccolta log', ls.collector ? 'attiva' : 'NON attiva']]),
      ro ? null : dialog('Logging and Reporting Settings', st => h('div', {}, frow('Salva i log su disco', chk(st, 'log_store', true), 'Spento: non si scrive nulla su disco e il Monitor mostra solo gli ultimi 15 minuti, tenuti in memoria (al massimo 300 MB). Lo storico gia\' salvato resta fino alla sua scadenza e ricompare se riattivi. Vale dal Commit.'), frow('Registra tutte le connessioni', chk(st, 'log_all', true), 'Ogni connessione viene registrata, anche se la regola non ha la spunta Log.'), frow('Giorni di log', inp(st, 'log_days', { num: true }), 'Minimo 2 (48 ore).'), frow('Spazio massimo (MB)', inp(st, 'log_max_mb', { num: true }), 'Massimo 10240 (10 GB). Se si raggiunge, i log piu\' vecchi vengono eliminati anche prima dei giorni indicati.')))),
    panel('NAT and Optimization', kv([['Tabella NAT gestita', yn(cur.manage_nat)], ['Usa ipset', yn(cur.use_ipset !== false)]]),
      ro ? null : dialog('NAT and Optimization', st => h('div', {}, frow('Gestisci la tabella NAT', chk(st, 'manage_nat'), 'Se attivo, il commit sostituisce l\'intera tabella nat con le regole di Policies > NAT. Se spento la tabella nat del firewall non viene toccata. Attiva solo dopo aver importato o ricreato il NAT esistente.'),
        frow('Usa ipset', chk(st, 'use_ipset', true), 'Le liste con 3 o piu\' indirizzi diventano un solo set (hash:net). Serve il pacchetto ipset su tutti i nodi.')))),
    S.cluster ? null : panel('High Availability: peer', peers.length ? h('table', { class: 'grid' }, h('tbody', {}, peers.map(p => h('tr', {}, h('td', {}, p.name), h('td', { class: 'mono' }, p.host), h('td', {}, p.reserve ? 'riserva' : ''))))) : h('span', { class: 'muted' }, 'Nessun peer.'),
      ro ? null : dialog('High Availability: peer (questo nodo e\' il master)', st => h('div', {}, editable(st.peers, [['Name', p => rowIn(p, 'name', 'node02', 110)], ['Host', p => rowIn(p, 'host', 'IP o hostname', 140)], ['Utente', p => rowIn(p, 'user', 'root', 70)], ['Porta', p => rowIn(p, 'port', '22', 50)],
        ['Riserva', p => h('input', { type: 'checkbox', checked: !!p.reserve, onchange: e => { p.reserve = e.target.checked; } })]], { name: '', host: '', user: 'root', port: 22, reserve: false }),
        h('button', { class: 'btn', style: 'margin-top:8px', onclick: async () => { try { const r = await api('POST', '/api/peers/test', {}); toast(r.results.map(x => (x.ok ? 'OK ' : 'KO ') + x.peer).join(', ') || 'Nessun peer salvato'); } catch (e) { showErrors(e); } } }, 'Test connessione SSH (peer salvati)')), true,
        st => st.peers.forEach(p => { p.port = parseInt(p.port || 22); p.user = p.user || 'root'; }))),
    (cur.system_accepts || []).length ? panel('Regole di infrastruttura', h('table', { class: 'grid' }, h('tbody', {}, cur.system_accepts.map(a => h('tr', {}, h('td', {}, a.iface || 'any'), h('td', {}, a.proto), h('td', {}, a.dport), h('td', { class: 'mono' }, a.source), h('td', {}, a.comment))))),
      ro ? null : dialog('Regole di infrastruttura (traffico verso il firewall)', st => editable(st.system_accepts, [['Interface', a => rowIn(a, 'iface', 'eth9', 70)], ['Protocol', a => rowIn(a, 'proto', 'udp / tcp / all', 110)], ['Porte', a => rowIn(a, 'dport', '5404-5406', 90)], ['Source', a => rowIn(a, 'source', '10.255.0.0/24', 130)], ['Commento', a => rowIn(a, 'comment', '', 140)]], { iface: '', proto: 'all', dport: '', source: '', comment: '' }), true)) : null,
    panel('Regole iptables grezze (avanzate)', kv([['INPUT', rawCount[0] + ' righe'], ['FORWARD', rawCount[1] + ' righe'], ['NAT', rawCount[2] + ' righe']]),
      ro ? null : dialog('Righe iptables grezze', st => h('div', {}, h('div', { class: 'b-warn', style: 'padding:6px;margin-bottom:6px' }, 'Solo per regole non ancora modellabili in zone/oggetti. Ammesse righe ":CATENA - [0:0]" e "-A INPUT ..." / "-A FORWARD ...". Vengono inserite dopo ESTABLISHED e prima delle regole a zone.'),
        frow('INPUT grezze', raw(st, 'raw_input')), frow('FORWARD grezze', raw(st, 'raw_forward')), frow('NAT grezze', raw(st, 'raw_nat'))), true))));
};


// ---- Policies / NAT
const natDesc = r => {
  const t = r.src_trans || { type: 'none' }, d = r.dst_trans || { type: 'none' };
  const out = [];
  if (t.type === 'dynamic-ip-and-port') out.push('Source: dynamic-ip-and-port ' + (t.translated === 'interface' ? '(IP dell\'interfaccia)' : t.translated));
  else if (t.type === 'static-ip') out.push('Source: static-ip ' + t.translated);
  if (d.type === 'static') out.push('Dest: ' + d.address + (d.port ? ':' + d.port : ''));
  return out.length ? out : [h('span', { class: 'any' }, 'no-NAT (nessuna traduzione)')];
};
PAGES.nat = async () => {
  let since = '';
  try { const sx = await api('GET', '/api/stats'); S.hits = sx.hits || {}; since = sx.since || ''; } catch (e) { S.hits = {}; }
  const ro = S.session.role !== 'admin', rules = S.cfg.nat_rules || [];
  const idx = r => rules.findIndex(x => x.id === r.id);
  async function moveNat(ch, d) {
    const a = rules.slice(), ids = new Set(ch.map(x => x.id)), isS = r => ids.has(r.id);
    if (d < 0) { for (let i = 1; i < a.length; i++) if (isS(a[i]) && !isS(a[i - 1])) [a[i - 1], a[i]] = [a[i], a[i - 1]]; }
    else { for (let i = a.length - 2; i >= 0; i--) if (isS(a[i]) && !isS(a[i + 1])) [a[i + 1], a[i]] = [a[i], a[i + 1]]; }
    await saveOrder('nat_rules', rules, a);
  }
  const setOff = async (ch, v) => { const ids = new Set(ch.map(x => x.id)); if (await save('nat_rules', rules.map(x => ids.has(x.id) ? { ...x, disabled: v } : x))) render(); };
  return h('div', {}, h('h2', {}, 'NAT Policy Rules'),
    S.cfg.settings.manage_nat ? null : h('div', { class: 'b-warn', style: 'padding:8px;margin-bottom:10px' }, 'La tabella NAT non e\' gestita da questa GUI: le regole qui sotto NON vengono applicate. Per attivarla: Device > Setup > NAT and Optimization.'),
    gridTable({ id: 'nat', rows: rules, key: r => r.id, drag: ro ? null : (keys, target, after) => saveOrder('nat_rules', rules, moveKeys(rules, r => r.id, keys, target, after)), open: r => !ro && editNat(r), rowClass: r => r.disabled ? 'off' : '', empty: 'Nessuna regola NAT.', top: h('label', {}, autoRefresh(), ' auto 5s'),
      cols: [['#', r => h('span', {}, ro ? null : h('span', { class: 'grip', title: 'Trascina per spostare la regola' }, icon('grip')), idx(r) + 1)], ['Name', r => h('div', {}, ro ? r.name : nameLink(r.name, () => editNat(r)), r.description ? h('div', { class: 'hint' }, r.description) : null)], ['Source Zone', r => lstZ(r.from)], ['Destination Zone', r => lstZ(r.to)], ['Source', r => lstA(r.source)], ['Destination', r => lstA(r.destination)], ['Service', r => lstS(r.service)],
        ['Translated Packet', r => natDesc(r).map(x => h('div', {}, x))], ['Options', r => r.disabled ? h('span', { class: 'tag' }, 'disabled') : null],
        ['Hit Count', r => S.status.never_committed ? '-' : fmtNum(S.hits[r.id] ? S.hits[r.id].pkts : 0), { class: 'num' }], ['Last Hit', r => S.status.never_committed ? '-' : (S.hits[r.id] && S.hits[r.id].last ? ago(S.hits[r.id].last) : 'mai'), { class: 'muted' }]],
      actions: ro ? [] : [{ label: 'Add', icon: 'plus', always: true, fn: () => editNat(null) },
        { label: 'Delete', icon: 'trash', fn: ch => confirmBox(`Eliminare ${ch.map(r => r.name).join(', ')}?`, async () => { const ids = new Set(ch.map(r => r.id)); if (await save('nat_rules', rules.filter(x => !ids.has(x.id)))) render(); }, 'Delete') },
        { label: 'Clone', fn: async ch => { const out = []; rules.forEach(r => { out.push(r); if (ch.some(c => c.id === r.id)) out.push({ ...JSON.parse(JSON.stringify(r)), id: '', name: copyName(rules.concat(out), r.name) }); }); if (await save('nat_rules', out)) render(); } },
        { label: 'Enable', fn: ch => setOff(ch, false) }, { label: 'Disable', fn: ch => setOff(ch, true) },
        { label: 'Move Top', fn: ch => saveOrder('nat_rules', rules, moveKeys(rules, r => r.id, ch.map(x => x.id), (rules.find(x => !ch.some(c => c.id === x.id)) || {}).id ?? null, false)) },
        { label: 'Move Up', fn: ch => moveNat(ch, -1) }, { label: 'Move Down', fn: ch => moveNat(ch, 1) },
        { label: 'Move Bottom', fn: ch => saveOrder('nat_rules', rules, moveKeys(rules, r => r.id, ch.map(x => x.id), null, false)) },
        { label: 'Rename', icon: 'edit', one: true, fn: ch => renameBox('nat_rule', ch[0].name, 'regola NAT') }] }),
    h('p', { class: 'hint' }, 'La NAT e\' una policy separata, valutata dall\'alto verso il basso (prima corrispondenza), e le regole Security si scrivono con gli indirizzi reali (post-NAT). Una regola senza traduzioni e\' una no-NAT: esclude quel traffico dalle regole sotto. ' +
      'Limiti di iptables: le regole con traduzione di sorgente (SNAT/masquerade) vanno su Source Zone "any"; le regole con traduzione di destinazione (DNAT) vanno su Dest Zone "any".'));
};

function editNat(r) {
  const isNew = !r;
  r = r || { name: '', description: '', from: ['any'], to: ['any'], source: ['any'], destination: ['any'], service: ['any'], src_trans: { type: 'none' }, dst_trans: { type: 'none' }, disabled: false };
  const name = h('input', { type: 'text', value: r.name }), desc = h('input', { type: 'text', value: r.description || '' });
  const dis = h('input', { type: 'checkbox', checked: r.disabled });
  const base = { any: true, anyDefault: true };
  const pFrom = picker(zoneOpts, r.from, { ...base, title: 'Source Zone', head: 'Zone' }), pTo = picker(zoneOpts, r.to, { ...base, title: 'Destination Zone', head: 'Zone' });
  const pSrc = picker(addrOpts, r.source, { ...base, title: 'Source Address', head: 'Address', free: FREE_ADDR, create: NEW_ADDR }), pDst = picker(addrOpts, r.destination, { ...base, title: 'Destination Address', head: 'Address', free: FREE_ADDR, create: NEW_ADDR });
  const pSvc = picker(svcOpts, r.service, { ...base, title: 'Service', head: 'Service', free: 'tcp/80, udp/53', create: NEW_SVC });
  const st = r.src_trans || { type: 'none' }, dt = r.dst_trans || { type: 'none' };
  const sType = h('select', {}, [['none', 'None'], ['dynamic-ip-and-port', 'Dynamic IP and Port (masquerade / SNAT)'], ['static-ip', 'Static IP (1:1, rete intera)']].map(([v, l]) => h('option', { value: v, selected: st.type === v }, l)));
  const sMode = h('select', {}, [['interface', 'Interface address (IP del firewall sulla zona di uscita)'], ['custom', 'Indirizzo / range / rete']].map(([v, l]) => h('option', { value: v, selected: (st.translated === 'interface' || !st.translated) === (v === 'interface') }, l)));
  const sAddr = h('input', { type: 'text', value: st.translated && st.translated !== 'interface' ? st.translated : '', placeholder: '203.0.113.10  |  203.0.113.10-203.0.113.20  |  10.1.0.0/24' });
  const dType = h('select', {}, [['none', 'None'], ['static', 'Destination Address Translation']].map(([v, l]) => h('option', { value: v, selected: dt.type === v }, l)));
  const dAddr = h('input', { type: 'text', value: dt.address || '', placeholder: '10.0.0.5' }), dPort = h('input', { type: 'text', value: dt.port || '', placeholder: 'vuota = stessa porta' });
  const rS = frow('Translated Address', h('div', {}, sMode, h('div', { style: 'margin-top:4px' }, sAddr)));
  const rD1 = frow('Translated Address', dAddr), rD2 = frow('Translated Port', dPort, 'Solo con un servizio tcp/udp a porta singola');
  const note = h('div', { class: 'hint' });
  function sync() {
    if (sType.value === 'static-ip') sMode.value = 'custom';
    rS.style.display = sType.value === 'none' ? 'none' : ''; sAddr.style.display = sMode.value === 'custom' ? '' : 'none';
    sMode.style.display = sType.value === 'dynamic-ip-and-port' ? '' : 'none';
    rD1.style.display = rD2.style.display = dType.value === 'none' ? 'none' : '';
    note.textContent = sType.value !== 'none' ? 'Regola di sorgente: Source Zone deve essere "any", Dest Zone una zona precisa se usi "Interface address".'
      : dType.value !== 'none' ? 'Regola di destinazione (DNAT): Dest Zone deve essere "any"; Source Zone = zona da cui arriva il traffico.' : 'Nessuna traduzione: il traffico che corrisponde esce dalla NAT senza modifiche (no-NAT).';
  }
  sType.onchange = sMode.onchange = dType.onchange = sync; sync();
  const panels = {
    General: h('div', {}, frow('Name', name), frow('Description', desc), frow('Disabled', h('label', {}, dis, ' regola disabilitata'))),
    'Original Packet': h('div', { class: 'panes3' }, pFrom.el, pSrc.el, pDst.el, pTo.el, pSvc.el),
    'Translated Packet': h('div', {}, h('h4', {}, 'Traduzione dell\'indirizzo SORGENTE (es. far uscire la LAN con l\'IP pubblico)'), frow('Translation Type', sType), rS, h('h4', {}, 'Traduzione dell\'indirizzo DESTINAZIONE (es. girare una porta verso un server interno)'), frow('Translation Type', dType), rD1, rD2, note)
  };
  const holder = h('div'), tabs = h('div', { class: 'mtabs' });
  const show = k => { holder.replaceChildren(panels[k]); [...tabs.children].forEach(t => t.classList.toggle('active', t.textContent === k)); };
  Object.keys(panels).forEach(k => tabs.append(h('div', { onclick: () => show(k) }, k))); show('General');
  modal(isNew ? 'NAT Policy Rule: nuova' : 'NAT Policy Rule: ' + r.name, h('div', {}, tabs, holder), [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => {
    const nr = { ...r, name: name.value.trim(), description: desc.value, disabled: dis.checked, from: pFrom.get(), to: pTo.get(), source: pSrc.get(), destination: pDst.get(), service: pSvc.get(),
      src_trans: sType.value === 'none' ? { type: 'none' } : { type: sType.value, translated: sType.value === 'dynamic-ip-and-port' && sMode.value === 'interface' ? 'interface' : sAddr.value.trim() },
      dst_trans: dType.value === 'none' ? { type: 'none' } : { type: 'static', address: dAddr.value.trim(), port: dPort.value.trim() } };
    if (emptyList([['Source Zone', nr.from], ['Destination Zone', nr.to], ['Source Address', nr.source], ['Destination Address', nr.destination], ['Service', nr.service]])) return false;
    const list = S.cfg.nat_rules || [];
    if (await save('nat_rules', isNew ? [...list, nr] : list.map(x => x.id === r.id ? nr : x))) render(); else return false;
  } }], true);
}

// ---- Device / Import-Export
PAGES.backup = async () => {
  const ro = S.session.role !== 'admin';
  const dl = async which => { try { const d = await api('GET', '/api/export?which=' + which); downloadJson(d, `pafw-${which}-${S.session.hostname}-${new Date().toISOString().slice(0, 10)}.json`); } catch (e) { showErrors(e); } };
  const file = h('input', { type: 'file', accept: '.json,application/json', disabled: ro });
  const doImport = () => {
    const f = file.files[0]; if (!f) return toast('Scegli un file .json', 'err');
    confirmBox('Sostituire il candidate con il contenuto del file? (Non cambia nulla sul firewall finche\' non fai Commit; con Revert torni alla running.)', async () => {
      try { const data = JSON.parse(await f.text()); const r = await api('POST', '/api/import-config', { rev: S.rev, data }); S.cfg = r.config; S.rev = r.rev; await refreshStatus(); toast('Configurazione caricata nel candidate', 'ok'); render(); }
      catch (e) { showErrors(e, 'Import rifiutato'); }
    }, 'Importa');
  };
  const legacy = { text: '', zones: true };
  const ta = h('textarea', { rows: 8, spellcheck: 'false', placeholder: 'Incolla qui l\'output di "iptables-save" oppure uno script con comandi "iptables -A ..."', disabled: ro, oninput: e => { legacy.text = e.target.value; } });
  const zc = h('input', { type: 'checkbox', checked: true, onchange: e => { legacy.zones = e.target.checked; } });
  const lf = h('input', { type: 'file', disabled: ro, onchange: async e => { if (e.target.files[0]) { legacy.text = await e.target.files[0].text(); ta.value = legacy.text; } } });
  const out = h('div');
  async function runLegacy(source, apply) {
    try {
      const r = await api('POST', '/api/import/legacy', { source, text: legacy.text, apply, rev: S.rev, create_zones: legacy.zones });
      const rep = r.report, st = rep.stats;
      if (r.applied) { S.cfg = r.config; S.rev = r.rev; await refreshStatus(); toast('Regole importate nel candidate: controlla e fai Commit', 'ok'); }
      const cls = { ok: 'ok', raw: 'warnx', warn: 'warnx', skip: 'muted' };
      out.replaceChildren(...[
        h('div', { class: r.applied ? 'b-info' : 'b-warn', style: 'padding:8px;margin:8px 0' }, r.applied ? 'IMPORTATO nel candidate (nulla e\' attivo finche\' non fai Commit).' : 'ANTEPRIMA: non e\' stato modificato nulla.'),
        h('table', { class: 'grid' }, h('tbody', {}, [['Regole FORWARD lette', st.forward_rules], ['Convertite in regole a zone', st.forward_converted], ['Saltate (stato ESTABLISHED/RELATED)', st.forward_skipped], ['Tenute grezze (FORWARD)', st.forward_raw],
          ['Regole INPUT (grezze, verso il firewall)', st.input_raw], ['NAT convertite', st.nat_converted], ['NAT grezze', st.nat_raw], ['Zone create', st.zones_new], ['Indirizzi creati', st.addresses_new], ['Servizi creati', st.services_new]]
          .map(([k, v]) => h('tr', {}, h('td', {}, k), h('td', { class: 'num' }, fmtNum(v)))))),
        rep.errors.length ? h('div', { class: 'b-crit', style: 'padding:8px;margin-top:8px' }, h('b', {}, 'Errori:'), h('ul', {}, rep.errors.map(x => h('li', {}, x)))) : null,
        rep.warnings.length ? h('div', { class: 'b-warn', style: 'padding:8px;margin-top:8px' }, h('b', {}, 'Da controllare:'), h('ul', {}, rep.warnings.map(x => h('li', {}, x)))) : null,
        h('h4', {}, 'Dettaglio (solo righe non convertite pulite)' + (rep.truncated ? ' - elenco troncato' : '')),
        h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['Dove', 'Esito', 'Riga', 'Nota'].map(x => h('th', {}, x)))),
          h('tbody', {}, rep.items.filter(i => i.level !== 'ok').slice(0, 300).map(i => h('tr', {}, h('td', {}, i.where), h('td', {}, h('span', { class: cls[i.level] || '' }, i.level)), h('td', { class: 'mono' }, i.text), h('td', { class: 'hint' }, i.note))))),
        !r.applied && !rep.errors.length && !ro ? h('div', { style: 'margin-top:10px' }, h('button', { class: 'btn primary', onclick: () => runLegacy(source, true) }, 'Importa nel candidate')) : null].filter(Boolean));
    } catch (e) { showErrors(e, 'Import fallito'); }
  }
  const card = (t, ...b) => h('div', { class: 'widget', style: 'margin-bottom:12px' }, h('div', { class: 'wt' }, t), h('div', { class: 'wb' }, b));
  return h('div', {}, h('h2', {}, 'Import / Export'),
    card('Backup della configurazione (JSON)', h('div', { class: 'toolbar' }, h('button', { class: 'btn', onclick: () => dl('candidate') }, 'Scarica candidate'), h('button', { class: 'btn', onclick: () => dl('running') }, 'Scarica running (ultimo commit)')),
      h('div', { class: 'toolbar' }, file, h('button', { class: 'btn', disabled: ro, onclick: doImport }, 'Carica nel candidate')),
      h('div', { class: 'hint' }, 'Il file contiene tutta la configurazione (zone, oggetti, regole, NAT, setup). Non contiene password: gli utenti locali e la chiave SSH restano sul nodo.')),
    card('Importa regole iptables esistenti (migrazione)',
      h('div', { class: 'hint' }, 'Converte le regole legacy in zone, oggetti e regole Security/NAT. Mette il risultato nel candidate: puoi rivederlo e correggerlo prima del Commit. Consigliato: parti dall\'iptables-save del firewall di produzione (o del suo clone) PRIMA del primo commit.'),
      h('div', { class: 'toolbar' }, h('button', { class: 'btn', disabled: ro, onclick: () => runLegacy('live', false) }, 'Anteprima dalle iptables attive di QUESTO nodo')),
      h('p', { class: 'muted' }, 'oppure incolla / carica un file:'), ta, h('div', { class: 'toolbar' }, lf, h('label', {}, zc, ' crea le zone mancanti dalle interfacce'),
        h('button', { class: 'btn', disabled: ro, onclick: () => legacy.text.trim() ? runLegacy('text', false) : toast('Incolla prima del testo', 'err') }, 'Anteprima')), out));
};

// ---- Device / Config Audit
PAGES.audit = async () => {
  const ro = S.session.role !== 'admin'; const r = await api('GET', '/api/history');
  const load = x => confirmBox('Caricare questa versione nel candidate? Le modifiche non committate andranno perse. Poi serve un commit per applicarla.', async () => { try { await api('POST', '/api/config/load', { id: x.id }); const c = await api('GET', '/api/config'); S.cfg = c.config; S.rev = c.rev; await refreshStatus(); toast('Versione caricata nel candidate', 'ok'); } catch (e) { showErrors(e); } }, 'Carica');
  return h('div', {}, h('h2', {}, 'Config Audit'), gridTable({ id: 'audit', rows: r.history, key: x => x.id, empty: 'Nessun commit eseguito.',
    cols: [['Versione', x => x.id, { class: 'mono' }], ['Quando', x => x.time.replace('T', ' ')], ['Utente', x => x.user], ['Commento', x => x.comment || '-'], ['Regole', x => x.rules], ['Zone', x => x.zones]],
    actions: ro ? [] : [{ label: 'Load', icon: 'disk', one: true, fn: ch => load(ch[0]) }] }));
};

// ---- Device / Live ruleset
PAGES.live = async () => {
  const r = await api('GET', '/api/live'); let flt = '', showRaw = false;
  const out = h('div'); const fmtChain = (n, c) => h('div', { class: 'widget', style: 'margin-bottom:10px' },
    h('div', { class: 'wt' }, `${n}  `, h('span', { class: 'muted' }, c.policy !== '-' ? `policy ${c.policy}` : 'custom chain'), `  (${c.rules.length} regole)`),
    c.rules.length ? h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ['#', 'Pkts', 'Bytes', 'Regola'].map(x => h('th', {}, x)))),
      h('tbody', {}, c.rules.filter(x => !flt || x.text.toLowerCase().includes(flt)).map(x => h('tr', {}, h('td', {}, x.n), h('td', { class: 'num' }, fmtNum(x.pkts)), h('td', { class: 'num' }, fmtBytes(x.bytes)), h('td', { class: 'mono' }, x.text))))) : h('div', { class: 'wb muted' }, 'vuota'));
  const draw = () => out.replaceChildren(...(showRaw ? [h('pre', { class: 'diff' }, r.raw)] : Object.entries(r.parsed.chains).map(([n, c]) => fmtChain(n, c))));
  draw();
  return h('div', {}, h('h2', {}, 'Live Ruleset (iptables-save)'), h('div', { class: 'toolbar' },
    h('input', { type: 'text', placeholder: 'Filtro...', oninput: e => { flt = e.target.value.toLowerCase(); draw(); } }), h('label', {}, h('input', { type: 'checkbox', onchange: e => { showRaw = e.target.checked; draw(); } }), ' formato grezzo'), h('button', { class: 'btn', onclick: render }, 'Refresh')), out);
};

// ---- Device / Administrators
PAGES.users = async () => {
  const me = S.session; let users = [];
  if (me.role === 'admin') users = (await api('GET', '/api/users')).users;
  const chpw = name => {
    const old = h('input', { type: 'password' }), p1 = h('input', { type: 'password' }), p2 = h('input', { type: 'password' });
    modal('Cambia password: ' + name, h('div', {}, name === me.user && me.role !== 'admin' ? frow('Password attuale', old) : null, frow('Nuova password', p1, 'minimo 10 caratteri'), frow('Ripeti', p2)),
      [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => { if (p1.value !== p2.value) { toast('Le password non coincidono', 'err'); return false; } try { await api('POST', `/api/users/${name}/password`, { password: p1.value, old: old.value }); toast('Password cambiata', 'ok'); } catch (e) { showErrors(e); return false; } } }]);
  };
  const add = () => {
    const n = h('input', { type: 'text', placeholder: 'es. mrossi' }), p = h('input', { type: 'password' }), ro = h('select', {}, ['admin', 'readonly'].map(x => h('option', { value: x }, x)));
    modal('Nuovo amministratore', h('div', {}, frow('Username', n, 'minuscole, numeri, . _ -'), frow('Password', p, 'minimo 10 caratteri'), frow('Ruolo', ro)),
      [{ label: 'Cancel' }, { label: 'OK', cls: 'primary', fn: async () => { try { await api('POST', '/api/users', { name: n.value, password: p.value, role: ro.value }); render(); } catch (e) { showErrors(e); return false; } } }]);
  };
  const mine = me.source === 'ad' ? h('span', { class: 'muted' }, 'Account Active Directory: la password si cambia in AD') : h('button', { class: 'btn', onclick: () => chpw(me.user) }, icon('key'), 'Cambia la mia password');
  if (me.role !== 'admin') return h('div', {}, h('h2', {}, 'Administrators'), h('div', { class: 'toolbar' }, mine));
  return h('div', {}, h('h2', {}, 'Administrators'),
    gridTable({ id: 'users', rows: users, key: u => u.name, top: mine,
      cols: [['Utente', u => u.name], ['Ruolo', u => u.role]],
      actions: [{ label: 'Add', icon: 'plus', always: true, fn: add },
        { label: 'Delete', icon: 'trash', allow: ch => !ch.some(u => u.name === me.user), fn: ch => confirmBox(`Eliminare ${ch.map(u => u.name).join(', ')}?`, async () => { try { for (const u of ch) await api('DELETE', '/api/users/' + u.name, {}); } catch (e) { showErrors(e); } render(); }, 'Delete') },
        { label: 'Password', icon: 'key', one: true, fn: ch => chpw(ch[0].name) }] }));
};


// ---- Device / Authentication (Active Directory)
PAGES.authn = async () => {
  if (S.session.role !== 'admin') return h('div', {}, h('h2', {}, 'Authentication (Active Directory)'), h('p', { class: 'muted' }, 'Solo gli amministratori possono vedere questa pagina.'));
  const a = await api('GET', '/api/auth');
  const inp = (k, ph, o) => h('input', { type: o && o.num ? 'number' : 'text', value: o && o.list ? (a[k] || []).join(', ') : (a[k] == null ? '' : a[k]), placeholder: ph || '', style: 'width:360px',
    oninput: e => { a[k] = o && o.num ? parseInt(e.target.value || 0) : (o && o.list ? e.target.value.split(',').map(x => x.trim()).filter(Boolean) : e.target.value); } });
  const chk = k => h('input', { type: 'checkbox', checked: !!a[k], onchange: e => { a[k] = e.target.checked; render2(); } });
  const warn = h('div');
  const render2 = () => { warn.replaceChildren(...(a.enabled && (a.tls === 'none' || !a.verify) ? [h('div', { class: 'b-warn', style: 'padding:6px;margin-top:8px' }, a.tls === 'none' ? 'LDAP in chiaro: la password degli utenti viaggia non cifrata. Usalo solo in laboratorio.' : 'Verifica del certificato AD disattivata: senza verifica LDAPS non protegge da un server falso.')] : [])); };
  render2();
  const tu = h('input', { type: 'text', placeholder: 'utente AD (es. mrossi)' }), tp = h('input', { type: 'password', placeholder: 'password' }), res = h('div', { style: 'margin-top:8px' });
  const cfgOut = () => { const c = JSON.parse(JSON.stringify(a)); return c; };
  const card = (t, ...b) => h('div', { class: 'widget', style: 'margin-bottom:12px' }, h('div', { class: 'wt' }, t), h('div', { class: 'wb' }, b));
  return h('div', {}, h('h2', {}, 'Authentication (Active Directory)'),
    h('div', { class: 'toolbar' }, h('button', { class: 'btn primary', onclick: async () => { try { await api('PUT', '/api/auth', cfgOut()); toast('Autenticazione salvata (subito attiva, non serve commit)', 'ok'); } catch (e) { showErrors(e, 'Configurazione rifiutata'); } } }, 'Salva')),
    card('Active Directory', frow('Abilita login AD', chk('enabled'), 'Gli utenti locali (es. admin) restano SEMPRE validi come accesso di emergenza se AD non risponde.'),
      frow('Domain controller', inp('servers', 'dc01.example.com, dc02.example.com', { list: true }), 'Provati in ordine'),
      frow('Porta', inp('port', '636', { num: true })),
      frow('Cifratura', h('select', { onchange: e => { a.tls = e.target.value; render2(); } }, [['ldaps', 'LDAPS (consigliato)'], ['none', 'Nessuna (solo lab)']].map(([v, l]) => h('option', { value: v, selected: a.tls === v }, l)))),
      frow('Verifica certificato', chk('verify'), 'Metti la CA aziendale (PEM) in /configurazioni/pafw-gui/tls/ad-ca.pem'),
      frow('File CA', inp('ca_file', '/configurazioni/pafw-gui/tls/ad-ca.pem')), warn),
    card('Utenti e gruppi', frow('Suffisso UPN', inp('upn_suffix', 'example.com'), 'Il login avviene come utente@suffisso: nessun account di servizio'),
      frow('Base DN', inp('base_dn', 'DC=example,DC=com')),
      frow('Gruppo admin', inp('group_admin', 'CN=FW-Admins,OU=Gruppi,DC=example,DC=com'), 'DN completo. Membri anche tramite gruppi annidati'),
      frow('Gruppo sola lettura', inp('group_readonly', 'CN=FW-ReadOnly,OU=Gruppi,DC=example,DC=com'), 'Chi non e\' in nessuno dei due gruppi NON entra'),
      frow('Timeout (s)', inp('timeout', '5', { num: true }))),
    card('Prova (con i valori qui sopra, anche non salvati)', h('div', { style: 'display:flex;gap:6px' }, tu, tp, h('button', { class: 'btn', onclick: async () => { try { const r = await api('POST', '/api/auth/test', { config: cfgOut(), user: tu.value, password: tp.value }); res.replaceChildren(h('span', { class: r.ok ? 'ok' : 'err' }, r.ok ? `OK: ruolo ${r.role}` : `KO: ${r.error}`)); } catch (e) { showErrors(e); } } }, 'Test login')), res));
};

// ---- Device / Audit log
PAGES.auditlog = async () => {
  const r = await api('GET', '/api/audit?limit=400');
  return h('div', {}, h('h2', {}, 'Audit Log'), gridTable({ id: 'auditlog', rows: r.audit.map((x, i) => ({ ...x, i })), key: x => x.i, select: false,
    cols: [['Quando', x => x.ts.replace('T', ' '), { class: 'mono' }], ['Utente', x => x.user], ['IP', x => x.ip, { class: 'mono' }], ['Action', x => x.action], ['Dettaglio', x => x.detail]] }));
};

// ---------------------------------------------------------------- avvio
(async () => {
  const snap = /^#snap=([0-9a-f]{16})$/.exec(location.hash || '');
  if (snap) { S.snap = snap[1]; S.logFilter = S.logApplied = ''; }
  const m = /^#sso=([\w-]+)$/.exec(location.hash || '');
  if (m) {
    history.replaceState(null, '', location.pathname);      // il token non resta nella barra degli indirizzi
    try {
      await api('POST', '/api/login/sso', { token: m[1] });
      await boot(); toast('Accesso trasferito: ora sei sul nodo ' + S.session.hostname, 'ok'); return;
    } catch (e) { showLogin(e.message); return; }
  }
  try { await api('GET', '/api/session'); await boot(); } catch (e) { showLogin(); }
})();
