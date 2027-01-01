// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// What no recording shows: recorded states changed at random (answers missing or half,
// every page, sentence, menu and card), drawn by the page's own code (design/web) on a
// stand-in for the DOM. compare.py then holds the views against these trees.
//   node mutate.mjs <recorded states> <folder to write> [how many] [seed]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const [from, to, many = '1500', seed = '1'] = process.argv.slice(2);

// --- the stand-in -----------------------------------------------------------------------
class Node {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.tag = tag; this.childNodes = []; this.at = new Map(); this.style = {}; this.on = {}; }
  setAttribute(k, v) { this.at.set(k, String(v)); }
  getAttribute(k) { return this.at.get(k) ?? null; }
  set className(v) { this.setAttribute('class', v); }
  get classList() { return { add: (...c) => this.setAttribute('class', [this.getAttribute('class'), ...c].filter(Boolean).join(' ')) }; }
  append(...kids) { this.childNodes.push(...kids.map((k) => (typeof k === 'object' ? k : String(k)))); }
  get firstChild() { return this.childNodes[0] || null; }
  addEventListener() {}
  focus() {}
}
const layer = new Node('div');
globalThis.document = { createElement: (t) => new Node(t), createElementNS: (_, t) => new Node(t), querySelector: () => layer, activeElement: null };
const clock = Date.prototype.toLocaleTimeString;
Date.prototype.toLocaleTimeString = function (_, how) { return clock.call(this, 'en-US', how).replace('\u202f', ' '); };

// The page's modules, as modules node can load.
const web = path.join(here, '../../../design/web');
const ui = path.join(here, 'work', 'ui');
fs.mkdirSync(ui, { recursive: true });
for (const f of fs.readdirSync(web)) if (f.endsWith('.js')) fs.copyFileSync(path.join(web, f), path.join(ui, f));
fs.writeFileSync(path.join(ui, 'package.json'), '{"type":"module"}');
const load = (f) => import(pathToFileURL(path.join(ui, f)));
const { h, icon } = await load('dom.js');
const M = await load('model.js');
const P = await load('pages.js');
const { btn, trialCard } = await load('parts.js');
const { home } = await load('home.js');
const { strangers, riseup } = await load('free.js');
const APP = fs.readFileSync(path.join(web, 'app.js'), 'utf8').replace(/\r/g, '');
const PAGES = eval(APP.match(/const PAGES = (\[[\s\S]*?\]\]);/)[1]);
const source = (name) => APP.match(new RegExp(`\\nfunction ${name}\\([\\s\\S]*?\\n}\\n`))[0];
const side = new Function('D', 'ui', 'M', 'h', 'icon', 'PAGES', source('side') + 'return side();');
const commands = new Function('D', 'ui', 'M', 'P', 'PAGES', 'ACT', 'go', source('commands') + 'return commands();');

// --- chance ------------------------------------------------------------------------------
let n = Number(seed) * 2654435761 >>> 0;
const rnd = () => { n = (n + 0x6d2b79f5) >>> 0; let t = Math.imul(n ^ (n >>> 15), 1 | n); t ^= t + Math.imul(t ^ (t >>> 7), 61 | t); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const one = (...a) => a[Math.floor(rnd() * a.length)];
const chance = (p) => rnd() < p;

const HOSTILE = ['<img src=x>', 'a\u202egpj.exe', 'x'.repeat(300), 'Zürich café', 'a|b', 'a::b', '{x}', ' spaced  out '];
const WHY = ['', '', 'The server said no.', 'The server does not answer. knet keeps trying.', 'This PC is not on a network.', 'Nothing goes around it.'];

function change(a, own) {
  const s = a.state;
  const set = (o, k, ...v) => { if (chance(0.12)) { const x = one(...v); if (x === undefined) delete o[k]; else o[k] = x; } };
  set(s, 'status', 'on', 'off', 'connecting', 'problem', 'blocked');
  set(s, 'wanted', true, false);
  set(s, 'why', ...WHY);
  set(s, 'pause', null, { left: 61 }, { left: 3599.6 });
  set(s, 'retrying', true, false);
  set(s, 'local', true, false);
  set(s, 'service', 'none', 'old', 'ready', '', undefined);
  set(s, 'mode', 'apps', 'browsers', 'everything');
  set(s, 'since', 0, 59, 60, 4000, 90000, 200000);
  set(s, 'latency_ms', null, 12, 49, 950, 1049, 1050, 12345, undefined);
  set(s, 'trial', null, { left: 30 }, undefined);
  set(s, 'network', null, undefined, { name: '', kind: 'wifi', known: false }, { name: 'Cafe', kind: 'wired', known: false }, { name: 'Home', kind: 'wifi', known: true }, { name: 'x', kind: 'none' });
  set(s, 'changes', 3);
  set(s.protection, 'holding', true, false);
  set(s.protection, 'kill_switch', true, false);
  set(s.protection, 'helper', 'asking', 'refused', 'on', 'off');
  set(s.protection, 'leftover', true);
  set(s.protection, 'part', 'missing', 'other', 'ok', undefined);
  if (s.server) {
    set(s.server, 'kind', 'free', 'way', 'rented', 'practice');
    set(s.server, 'by', 'riseup', 'volunteer', 'university', undefined);
    set(s.server, 'country', 'US', 'NL', 'JP', 'UK', '', undefined);
    set(s.server, 'chosen_country', 'US', 'NL', 'JP', 'DE', 'XQ', '', undefined);
    set(s.server, 'city', 'amsterdam', '', 'Seattle', undefined);
    set(s.server, 'name', ...HOSTILE, 'Helsinki');
  } else if (chance(0.3)) s.server = { id: 'free', kind: 'free', name: 'Free' };
  set(s.address, 'choice', 'site', 'connection', 'timer', 'fixed', 'server');
  set(s.address, 'can_generate', true, false);
  set(s.address, 'can_move', true, false);
  set(s.address, 'current', '::', '', '2001:db8::1', 'fe80::', '10.1.2.3', undefined);
  set(s.address, 'next_at', 0, s.now + 75, undefined);
  set(s.address, 'prefix_len', 0, 48, 64, 128, undefined);
  for (const k of ['home4', 'home6', 'tunnel4', 'tunnel6']) set(s.seen, k, null, undefined, { ip: k.endsWith('4') ? '192.0.2.7' : '2001:db8:1:2:3:4:5:6' }, { ip: k.endsWith('4') ? '192.0.2.9' : '2001:db8::9', country: one('NL', 'US', 'XQ') });
  set(s.traffic, 'total', 0, 5);
  set(s.traffic, 'open', 0, 1234);

  if (a.history) { set(a.history, 'down', [], [0, 0, 0], [5e9, 1, 2], Array.from({ length: 400 }, (_, i) => i * 997)); set(a.history, 'up', [], [0], [12345678, 0, 999999, 1000000]); }
  for (const c of [...(a.conns?.open || []), ...(a.conns?.recent || [])]) {
    set(c, 'program', '', ...HOSTILE);
    set(c, 'host', 'example.com', 'sub.example.com', ...HOSTILE);
    set(c, 'via', 'tunnel', 'direct', 'blocked');
    set(c, 'state', 'open', 'opening', 'ended', 'failed');
    set(c, 'down', 0, 999, 1000, 1500, 999999, 1000000, 104857600, 2e12, 3e15);
    set(c, 'says', '', 'knet refused it.');
    set(c, 'why', '', 'a rule');
    set(c, 'address', '', '2001:db8:1:2:3:4:5:6', '192.0.2.1', undefined);
  }
  if (a.conns && chance(0.05)) a.conns.open = [];
  if (a.settings) {
    set(a.settings, 'auto_next', true, false, undefined);
    set(a.settings, 'auto_on', true, false);
    set(a.settings, 'only_generated', true, false);
    set(a.settings, 'check_address', true, false, undefined);
    set(a.settings, 'lan', 'direct', 'block');
    set(a.settings, 'dns', 'server', '1.1.1.1', '8.8.8.8', 'other');
    set(a.settings, 'move_minutes', 0, 10, 7, undefined);
  }
  if (a.servers) for (const v of a.servers) { set(v, 'kind', 'free', 'way', 'rented', 'practice'); set(v, 'chosen', true, false); set(v, 'name', ...HOSTILE); set(v, 'flags', 0, 2, 3); set(v, 'last_ok', 0, 5); }
  if (a.servers && chance(0.05)) a.servers = a.servers.slice(0, 1);
  if (a.free) {
    set(a.free, 'loading', true, false);
    set(a.free, 'says', '', 'The list could not be fetched.');
    set(a.free, 'at', 0, s.now - 100, s.now - 400000);
    set(a.free, 'home_name', '', 'Netherlands', 'United States', undefined);
    set(a.free, 'countries', [], a.free.countries.slice(0, 3), a.free.countries.slice(0, 9));
    for (const c of a.free.countries) { set(c, 'ms', null, 5, 1234.5); set(c, 'by', 'riseup', 'volunteer'); }
  }
  if (a.rules) {
    const match = () => one('steam', 'Steam.EXE', 'chrome', 'example.com', 'EXAMPLE.com', 'com', a.conns?.open[0]?.program || 'x', a.conns?.open[0]?.host || 'y', a.conns?.open[1]?.host || 'z');
    for (const list of [a.rules.programs, a.rules.sites]) while (chance(0.6)) list.push({ id: 100 + list.length, match: match(), action: one('tunnel', 'direct', 'block'), hits: one(0, 1, 7) });
    set(a.rules.trackers, 'on', true, false);
    set(a.rules.trackers, 'updated', 0, s.now - 5, s.now - 90000, s.now - 9000000);
  }
  if (chance(0.3)) a.events = [{ n: 1, kind: one('good', 'info', 'warning', 'bad', 'new'), text: one(...HOSTILE, 'Turned on.'), at: s.now - 4000 }, { n: 2, kind: 'good', text: 'On.', at: s.now }];
  if (chance(0.1)) a.events = [];

  const tool = one(...Object.keys(P.TOOLS));
  own.tool = tool;
  if (chance(0.7)) {
    const result = {
      leaks: { ok: chance(0.5), says: 'Nothing shows.', note: one('', 'Nothing shows.', 'But one thing.'), rows: [{ what: 'IPv4', through: one(null, '192.0.2.1'), without: one(null, '192.0.2.2'), hidden: chance(0.5) }] },
      speed: { through: one(null, { down_mbit: 93.5, up_mbit: 10, ms: 31 }), without: one(null, { down_mbit: 0, up_mbit: 0, ms: 0 }, { down_mbit: 187, up_mbit: 20.25, ms: 12 }, { down_mbit: 50, up_mbit: 2, ms: 60 }) },
      addresses: { addresses: one([], ['2001:db8::1', '192.0.2.3']) },
      devices: { devices: one([], [{ name: '', address: '10.0.0.2' }, { name: one(...HOSTILE), address: '10.0.0.3', note: 'This PC' }]) },
      ports: { ports: one([], [{ port: 80, use: 'Web', open: true }, { port: 22, use: 'Remote sign-in', open: false }]) },
      dns: { records: one([], [{ kind: 'A', value: '192.0.2.1' }]) },
      trace: { stops: one([], [{ n: 1, address: '10.0.0.1', ms: 2 }, { n: 2, address: '', ms: null }]) },
      ping: { times: one([], [12, null, 13.5]) },
    }[tool];
    a['job.' + tool] = { state: one('running', 'done', 'failed'), progress: one(0, 0.35, 1), says: one('', 'Done.', 'Asking.', result.says || 'Done.'), result: one(result, result, null) };
  }

  const c0 = a.conns?.open[0], c1 = a.conns?.recent?.[0];
  const put = (p, k, ...v) => { if (chance(p)) own[k] = String(one(...v)); };
  own.page = one('home', 'home', 'connections', 'addresses', 'servers', 'rules', 'tools', 'events', 'settings');
  put(0.25, 'menu', 'server', 'mode', 'choice', 'move', 'pause');
  put(0.35, 'sel', 'station|laptop', 'station|provider', 'station|server', 'station|site', 'how', 'program|' + (c0?.program ?? ''), 'site|' + (c0?.host ?? 'x'), 'conn|' + (c0?.id ?? 1), 'conn|' + (c1?.id ?? 2), 'conn|999999');
  put(0.15, 'filter', 'open', 'ended', 'blocked', 'all');
  put(0.1, 'q', 'exa', 'CHROME', 'zzzz', ' ');
  put(0.15, 'find', 'j', 'uk', 'holland', ' Ger', 'zzz', 'cura', ' ');
  put(0.08, 'gone', '1');
  put(0.1, 'wide', '1');
  put(0.15, 'table', '1');
  put(0.2, 'hover', 0, 120, 299);
  put(0.1, 'turning', '1', '0');
  put(0.2, 'busy', 'free', 'fastest', 'trackers', 'way', 'pair', 'login');
  put(0.1, 'sure', 'closeAll:', 'quit:', 'unapprove:', 'removeServer:' + (a.servers?.[1]?.id ?? 'x'), 'closeOf:program|' + (c0?.program ?? ''));
  put(0.15, 'was', '192.0.2.50', '2001:db8:9:9::9');
  put(0.08, 'later.service', '1');
  put(0.08, 'later.net Cafe', '1');
  put(0.15, 'more.kill_switch', '1');
  put(0.1, 'more.approval', '1');
  if (chance(0.2) && c0) own.hold = [c1?.id, c0.id, 424242].filter((x) => x !== undefined).join(',');
  put(0.15, 'add', 'way', 'code', 'install', 'rent');
  put(0.1, 'otherDns', '1');
  put(0.1, 'renaming', a.servers?.[1]?.id ?? 'x');
  put(0.1, 'form.rename', '', 'New');
  put(0.1, 'form.dns', '', '8.8.4.4');
  put(0.15, 'form.newsite', 'a.com');
  put(0.15, 'form.actsite', 'block', 'tunnel');
  put(0.2, 'form.t' + tool, 'example.org');
  put(0.1, 'form.wuser', 'me');
  put(0.1, 'form.code', 'knet1.abc');
  put(0.1, 'login', 'Japan', 'Japan\nChile');
  put(0.08, 'loginError', 'No.');
  put(0.08, 'wayError', 'a.conf: no\nb.ovpn: no', 'x: y');
  put(0.08, 'pairError', 'Not complete.');
  put(0.08, 'installNote', 'The window is open.');
  if (a.servers) put(0.2, 'tested.' + a.servers[a.servers.length - 1]?.id, 'Testing', '', 'It answered in 40 ms.');
  put(0.4, 'liveRows', 3, 4, 9);
  put(0.4, 'chartW', 0, 200, 446);
  put(0.4, 'chartH', 0, 84, 228);
  if (chance(0.15)) for (const [list] of [[a.rules?.sites]]) for (const r of list || []) if (chance(0.5)) own['undo.site|' + r.match] = one('', 'direct');
  if (chance(0.15)) for (const k of ['history', 'conns', 'settings', 'servers', 'free', 'rules', 'addresses', 'events']) {
    if (!chance(0.3)) continue;
    if (k === 'events') a.events = []; else delete a[k];
    if (chance(0.5)) own['err.' + k] = 'knet did not answer. Check that it is still running.';
  }
  delete own.trial;
  put(0.1, 'trial', 0, 7, 60);
  if (chance(0.04)) own.closed = 'knet has closed. You can close this window.';
  if (chance(0.04)) { delete a.state; if (chance(0.6)) own.why = one('', 'It is busy.'); }
  if (chance(0.08)) { own['toast.text'] = 'Copied.'; if (chance(0.5)) own['toast.undo'] = '1'; if (chance(0.3)) own['toast.bad'] = '1'; if (chance(0.3)) { own['toast.offer'] = 'Turn on'; own['toast.do'] = 'connect'; } }
  if (chance(0.06)) { own.pal = '1'; own['pal.q'] = one('', 'free', 'server  use', 'SWITCH off', 'qqqq', 'go to'); own['pal.at'] = String(one(0, 0, 2)); }
  else if (chance(0.04)) {
    own.ask2 = one('', 'Japan', 'Netherlands');
    if (chance(0.5)) own['ask2.ask'] = '1';
    // the same card for Riseup, which always asks
    if (chance(0.3)) { own.ask2 = ''; own['ask2.who'] = 'riseup'; own['ask2.ask'] = '1'; }
  }
}

// --- drawing as app.js does ------------------------------------------------------------------
function state(a, own, rates) {
  const u = {
    page: own.page || 'home', sel: null, menu: own.menu ?? null, later: {}, more: {}, wide: !!own.wide, sure: own.sure ?? null, busy: own.busy ?? null,
    hover: own.hover === undefined ? null : +own.hover, hold: own.hold ? own.hold.split(',').map(Number) : null, table: !!own.table,
    q: own.q || '', filter: own.filter || 'open', tool: own.tool || 'leaks', add: own.add || '', otherDns: !!own.otherDns, pairError: own.pairError || '',
    wayError: own.wayError ? own.wayError.split('\n') : [], installNote: own.installNote || '', renaming: own.renaming ?? null, tested: {}, undo: {},
    find: own.find || '', login: own.login === undefined ? null : own.login.split('\n').map((name) => ({ name })), loginError: own.loginError || '', was: own.was ?? null,
    turning: own.turning === undefined ? null : own.turning === '1', form: {}, chartW: +(own.chartW || 0), chartH: +(own.chartH || 0), liveRows: +(own.liveRows || 4),
  };
  if (own.sel) {
    const [type, ...rest] = own.sel.split('|'), x = rest.join('|');
    u.sel = type === 'station' ? { type, id: x } : type === 'conn' ? { type, id: +x } : type === 'how' ? { type } : { type, name: x };
  }
  for (const [k, v] of Object.entries(own)) {
    const at = k.indexOf('.'), kind = k.slice(0, at), name = k.slice(at + 1);
    if (kind === 'later' || kind === 'more') u[kind][name] = true;
    if (kind === 'tested' || kind === 'form') u[kind][name] = v;
    if (kind === 'undo') u.undo[name] = v || null;
  }
  const D = { state: a.state || null, history: null, conns: null, settings: null, servers: null, free: null, rules: null, addresses: null, events: [], jobs: {}, rates, gone: !!own.gone, why: own.why ?? null, err: {}, ui: u };
  for (const [k, v] of Object.entries(a)) if (k.startsWith('job.')) D.jobs[k.slice(4)] = v; else D[k] = v;
  for (const [k, v] of Object.entries(own)) if (k.startsWith('err.')) D.err[k.slice(4)] = v;
  return D;
}

function draw(D, own) {
  const retry = () => btn('Try again', 'retry', '', '.pri');
  const notice = (...w) => h('div.notice', { 'data-k': 'notice' }, icon('laptop'), w);
  let nav = [], trial = [], main = [], phase = null;
  if (own.closed) main = [notice(h('p', null, own.closed))];
  else if (!D.state) main = [D.why === null ? notice(h('p', null, 'Opening knet')) : notice(h('p', { role: 'alert' }, 'knet is not answering. Open it again from the Start menu.'), D.why ? h('p', null, D.why) : null, retry())];
  else {
    phase = M.phase(D);
    nav = side(D, D.ui, M, h, icon, PAGES);
    trial = own.trial === undefined ? [] : [trialCard(D, own.trial)];
    const p = D.ui.page, lost = D.gone && p !== 'home' ? h('div.lost', { 'data-k': 'lost', role: 'alert' }, 'knet is not answering. What you see here may be old. Open knet again from the Start menu.') : null;
    const ended = phase === 'off' && D.state.why && p !== 'home' ? h('div.lost', { 'data-k': 'ended', role: 'alert' }, D.state.why) : null;
    try { main = [lost, ended, (p === 'home' ? home : P[p])(D)].filter(Boolean); }
    catch (e) { nav = []; trial = []; main = [notice(h('p', { role: 'alert' }, 'This page could not be shown, because knet sent something it cannot read.'), retry())]; draw.threw = e; }
  }
  layer.childNodes = [];
  if (own['ask2.who'] === 'riseup') riseup();
  else if (own.ask2 !== undefined) strangers(own.ask2, !!own['ask2.ask']);
  else if (own.pal && D.state) {
    const words = (own['pal.q'] || '').toLowerCase().split(/\s+/).filter(Boolean), at = +own['pal.at'];
    const shown = commands(D, D.ui, M, P, PAGES, {}, () => {}).filter((c) => words.every((w) => c[0].toLowerCase().includes(w)));
    const lines = shown.length ? shown.map((c, i) => h('li', { role: 'option', id: 'o' + i, 'aria-selected': String(i === at) }, h('span', null, c[0]), h('small', null, c[1]))) : [h('li.none', { 'aria-selected': String(at === 0) }, 'Nothing matches. Try "address" or "server".')];
    const input = h('input', { type: 'text', placeholder: 'What do you want to do?', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'pl', 'aria-label': 'Command', autocomplete: 'off', spellcheck: 'false', 'aria-activedescendant': 'o' + at });
    input.value = own['pal.q'] || '';
    layer.append(h('div.scrim', null, h('div.pal', { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Commands' }, input, h('ul', { id: 'pl', role: 'listbox' }, lines))));
  }
  const toast = own['toast.text'] === undefined ? null : h('div.toast' + (own['toast.bad'] ? '.bad' : ''), { 'data-k': 'toast' }, h('span', null, own['toast.text']), own['toast.undo'] ? btn('Undo', 'toastUndo', '', '.flat') : null,
    own['toast.offer'] ? btn(own['toast.offer'], 'offer', own['toast.do'], '.flat') : null, own['toast.bad'] ? btn('Dismiss', 'dismiss', '', '.flat') : null);
  return h('body', null,
    h('div', { id: 'app', 'data-phase': phase }, h('nav', { id: 'side', 'aria-label': 'Pages' }, nav), h('div', { id: 'trial' }, trial), h('main', { id: 'main', tabindex: '-1' }, main)),
    h('div', { id: 'layer' }, ...layer.childNodes), h('p', { id: 'announce', role: 'status', 'aria-live': 'polite' }), h('div', { id: 'toast', role: 'status', 'aria-live': 'polite' }, toast));
}

function tree(n) {
  if (typeof n === 'string') return { w: n };
  const a = Object.fromEntries(n.at);
  const css = Object.entries(n.style).map(([k, v]) => `${k}: ${v}`).join('; ');
  if (css) a.style = css;
  const o = { t: n.tag, a, c: n.childNodes.map(tree) };
  if (n.tag === 'input' || n.tag === 'select') o.v = n.value === undefined ? '' : String(n.value);
  return o;
}

// --- go ------------------------------------------------------------------------------------
fs.mkdirSync(to, { recursive: true });
for (const f of fs.readdirSync(to)) fs.rmSync(path.join(to, f));
const files = fs.readdirSync(from).filter((f) => f.endsWith('.json')).sort();
const threw = new Map();
let made = 0;
for (let i = 0; i < Number(many); i++) {
  const rec = JSON.parse(fs.readFileSync(path.join(from, one(...files)), 'utf8'));
  const a = rec.answers, own = {};
  for (const k of ['page', 'filter', 'tool', 'form.user', 'form.port', 'chartW', 'chartH', 'liveRows']) if (rec.own[k] !== undefined) own[k] = rec.own[k];
  if (!a.state) continue;
  change(a, own);
  Date.now = () => rec.now;
  draw.threw = null;
  let body;
  try { body = draw(state(a, own, rec.rates || {}), own); }
  catch (e) { threw.set(e.message, (threw.get(e.message) || 0) + 1); continue; }
  // The page threw while drawing: it has nothing to be measured by.
  if (draw.threw) { threw.set(draw.threw.message, (threw.get(draw.threw.message) || 0) + 1); continue; }
  const t = tree(body);
  const answers = Object.fromEntries(Object.entries(a).filter(([, v]) => v !== null && v !== undefined));
  // The toast and the layer are read back off the tree by compare.py, like a recording's.
  fs.writeFileSync(path.join(to, `m${String(i).padStart(5, '0')}.json`), JSON.stringify({ name: 'm' + i, now: rec.now, answers, rates: rec.rates || {}, own, tree: t }));
  made++;
}
console.log(`${made} states made`);
for (const [k, v] of threw) console.log(`the page itself threw ${v} times: ${k}`);
