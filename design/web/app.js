// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
import { h, icon, patch } from './dom.js';
import { hello, call, Refused } from './api.js';
import * as M from './model.js';
import { btn, trialCard } from './parts.js';
import { found, riseup, strangers } from './free.js';
import { home } from './home.js';
import { hoverAt } from './chart.js';
import * as P from './pages.js';
import { palette } from './palette.js';

const $ = (q, el = document) => el.querySelector(q);
const PAGES = [['home', 'Home', 'home'], ['connections', 'Connections', 'list'], ['addresses', 'Addresses', 'at'], ['servers', 'Servers', 'server'],
  ['rules', 'Rules', 'rules'], ['tools', 'Tools', 'tools'], ['events', 'What happened', 'events'], ['settings', 'Settings', 'gear']];
const VIEWS = { home, ...P };

const D = {
  state: null, history: null, conns: null, settings: null, servers: null, free: null, rules: null, addresses: null, events: [], jobs: {}, rates: {}, gone: false, why: null, err: {},
  ui: {
    page: 'home', sel: null, menu: null, later: {}, more: {}, wide: false, sure: null, busy: null, hover: null, hold: null, table: false,
    q: '', filter: 'open', tool: 'leaks', add: '', otherDns: false, pairError: '', wayError: [], installNote: '', renaming: null, tested: {}, undo: {},
    find: '', login: null, loginError: '', was: null, turning: null,
    form: { user: 'root', port: '22' }, chartW: 0, chartH: 84, liveRows: 4,
  },
};
const ui = D.ui;
let closed = '';

/* ---------- drawing ---------- */
function side() {
  const p = M.phase(D), open = D.state.traffic.open, cls = M.powerClass(D);
  // "On" and "on for practice" must not look alike.
  const word = p === 'on' && M.practice(D) ? 'Practice' : M.switchWord(D);
  return [
    // Home has the big switch; everywhere else this one is at hand.
    ui.page === 'home' ? h('div.brand', { 'data-k': 'brand' }, icon('shield'), h('b.lbl', null, 'knet')) : h('button.power' + (cls ? '.' + cls : ''), { type: 'button', role: 'switch', 'aria-checked': String(M.wanted(D)), 'data-k': 'power', 'data-act': 'toggle', disabled: p === 'gone', title: 'Turn knet on or off (Ctrl+Enter)', 'aria-label': 'knet: ' + word },
      h('span.sw'), h('span.lbl', null, h('b', null, word), h('small', null, M.here(D)))),
    ...PAGES.map(([id, name, ic], i) => h('button.nav', { type: 'button', 'data-k': 'nav:' + id, 'data-act': 'go', 'data-arg': id, 'aria-current': ui.page === id ? 'page' : null, title: `${name} (${i + 1})`, 'aria-label': name },
      icon(ic), h('span.lbl', null, name), id === 'connections' && open ? h('span.n', null, String(open)) : null)),
    h('button.nav.foot', { type: 'button', 'data-k': 'palette', 'data-act': 'palette', title: 'Commands (Ctrl+K)', 'aria-label': 'Commands' }, icon('search'), h('span.lbl', null, 'Search'), h('kbd.lbl', null, 'Ctrl K')),
  ];
}

const rowsNow = () => [...document.querySelectorAll('#main [data-row]')];
// A page with one sentence and nothing else: before the first answer, after knet
// closed, or when an answer could not be drawn.
function notice(...words) {
  patch($('#side'), []);
  patch($('#trial'), []);
  patch($('#main'), [h('div.notice', { 'data-k': 'notice' }, icon('laptop'), words)]);
}
const retryBtn = () => btn('Try again', 'retry', '', '.pri');

function render() {
  if (closed) return notice(h('p', null, closed));
  if (!D.state) {
    return D.why === null ? notice(h('p', null, 'Opening knet'))
      : notice(h('p', { role: 'alert' }, 'knet is not answering. Open it again from the Start menu.'), D.why ? h('p', null, D.why) : null, retryBtn());
  }
  try { draw(); }
  catch (e) {
    console.error(e);
    notice(h('p', { role: 'alert' }, 'This page could not be shown, because knet sent something it cannot read.'), retryBtn());
  }
}
let measured = false;
let opens = {};      // the open menu, how high the window was when it opened, and whether it opened upwards
function draw() {
  const main = $('#main');
  const wide = ui.wide = innerWidth >= 1440 && innerHeight >= 800;
  const on = document.activeElement;
  const row = on?.closest?.('[data-row]');
  const at = row ? rowsNow().indexOf(row) : -1;
  patch($('#side'), side());
  const p = M.phase(D);
  $('#app').dataset.phase = p;
  const lost = D.gone && ui.page !== 'home' ? h('div.lost', { 'data-k': 'lost', role: 'alert' }, 'knet is not answering. What you see here may be old. Open knet again from the Start menu.') : null;
  // Why knet turned itself off must not wait for the user to visit the home page.
  const ended = p === 'off' && D.state.why && ui.page !== 'home' ? h('div.lost', { 'data-k': 'ended', role: 'alert' }, D.state.why) : null;
  patch(main, [lost, ended, VIEWS[ui.page](D)].filter(Boolean));
  drawTrial();
  // What had the keyboard is gone: stay at the same place in the list.
  if (row && document.activeElement === document.body) {
    const rows = rowsNow();
    (rows.find((r) => r.dataset.row === row.dataset.row) || rows[Math.min(at, rows.length - 1)])?.focus({ preventScroll: true });
  }
  // An open menu ends where the window does. One that does not fit under its button opens
  // upwards when there is more room above, up to where the page begins, and stays up until it is shut.
  const open = $('.picker > [aria-expanded=true]'), root = document.documentElement.style;
  if (!open) opens = {};
  else {
    const r = open.getBoundingClientRect(), below = innerHeight - r.bottom - 14, above = r.top - $('#main').getBoundingClientRect().top - 14, list = $('.picker > .menu'), inner = list.querySelector('.scroll');
    if (opens.of !== ui.menu || opens.high !== innerHeight) opens = { of: ui.menu, high: innerHeight, up: false };
    if (above > below && list.offsetHeight + list.scrollHeight - list.clientHeight + (inner ? inner.scrollHeight - inner.clientHeight : 0) > below) opens.up = true;
    root.setProperty('--room', Math.max(110, opens.up ? above : below) + 'px');
    root.setProperty('--mtop', opens.up ? 'auto' : '');
    root.setProperty('--mbottom', opens.up ? 'calc(100% + 4px)' : '');
  }
  // The chart takes what is left of the window, and the list beside it as many rows as fit.
  const plot = $('.plot'), list = $('.lrows'), fit = list ? Math.max(3, Math.floor(list.clientHeight / list.firstChild.offsetHeight)) : ui.liveRows;
  if ((plot?.clientWidth && (plot.clientWidth !== ui.chartW || plot.clientHeight !== ui.chartH)) || fit !== ui.liveRows) {
    if (plot) { ui.chartW = plot.clientWidth; ui.chartH = plot.clientHeight; }
    ui.liveRows = fit;
    if (!measured) { measured = true; try { draw(); } finally { measured = false; } }
  }
}

/* ---------- the trial minute ---------- */
// knet says how many whole seconds are left. The page keeps its own end time and only
// moves it when the two differ by more than knet's rounding can explain.
let trialEnd = null, trialFocus = false, trialWarned = false;
const secsLeft = () => Math.max(0, Math.ceil((trialEnd - performance.now()) / 1000));
const announce = (text) => { $('#announce').textContent = text; };
function trialHeard() {
  const t = D.state.trial;
  if (!t) {
    if (trialEnd !== null) announce('');
    trialEnd = null; trialFocus = trialWarned = false;
    return;
  }
  const end = performance.now() + t.left * 1000;
  if (trialEnd === null) announce('Everything goes through knet for a minute. Press Keep to stay. Without Keep it goes back by itself.');
  if (trialEnd === null || Math.abs(end - trialEnd) > 1500) trialEnd = end;
}
function drawTrial() {
  patch($('#trial'), trialEnd === null ? [] : [trialCard(D, secsLeft())]);
  const keep = $('#trial [data-act=keep]');
  // Once, and not out of the command list.
  if (keep && !trialFocus && !$('#layer').firstChild) { trialFocus = true; keep.focus(); }
}
setInterval(() => {
  const n = $('#trial .secs');
  if (trialEnd === null || D.gone || !n) return;
  const left = secsLeft();
  if (n.textContent !== String(left)) n.textContent = left;
  if (left <= 10 && !trialWarned) { trialWarned = true; announce('10 seconds left. Press Keep, or knet goes back by itself.'); }
}, 50);

let toastTimer, toastUndo = null;
function toast(text, undo = null, bad = false, offer = null) {
  toastUndo = undo;
  patch($('#toast'), [h('div.toast' + (bad ? '.bad' : ''), { 'data-k': 'toast' }, h('span', null, text), undo ? btn('Undo', 'toastUndo', '', '.flat') : null,
    offer ? btn(offer[0], 'offer', offer[1], '.flat') : null, bad ? btn('Dismiss', 'dismiss', '', '.flat') : null)]);
  clearTimeout(toastTimer);
  // What went wrong stays until it has been read.
  if (!bad) toastTimer = setTimeout(() => patch($('#toast'), []), offer ? 8000 : 5000);
}

/* ---------- asking knet ---------- */
let fails = 0, running = null, again = false, tick = 0, seenEvent = -1, seenChanges = null;
const stale = { rules: true, servers: true, settings: true, free: true };

// What each answer must hold before the page draws from it.
// What changes from one answer to the next and is worth remembering.
let wasOn = null;
function heard() {
  const st = D.state, on = st.status === 'on', ip = st.seen.tunnel4?.ip;
  trialHeard();
  // The address sites saw last, kept while knet moves on to another one.
  if (st.status === 'off' && !st.wanted) ui.was = null;
  else if (on && ip && M.place(D)) ui.was = ip;
  // How far the servers are is known a little better after each connection.
  if (on !== wasOn) { wasOn = on; stale.free = true; }
  if (ui.turning !== null && (st.wanted === ui.turning || Date.now() > ui.turnEnd)) ui.turning = null;
  // Settings, servers or rules were changed, perhaps in another window.
  if (st.changes !== seenChanges) { seenChanges = st.changes; stale.rules = stale.servers = stale.settings = stale.free = true; }
}
const lists = (...keys) => (v) => keys.every((k) => Array.isArray(v?.[k]));
const SHAPE = {
  state: (v) => !!(v?.status && v.address && v.seen && v.traffic && v.proxy && v.protection),
  history: lists('up', 'down'), conns: lists('open', 'recent'), addresses: lists('now'), rules: (v) => lists('programs', 'sites', 'seen')(v) && !!v.trackers,
  servers: Array.isArray, free: lists('countries'), settings: (v) => !!v?.lan, events: Array.isArray,
};
async function ask(name, path, limit) {
  const got = await call('GET', path, null, limit);
  if (!SHAPE[name](got)) throw new Error('knet sent an answer this page cannot read.');
  return got;
}
const take = async (name, path) => {
  try { D[name] = await ask(name, path, 8000); }
  catch (e) { D.err[name] = e.message; throw e; }
  delete D.err[name];
  stale[name] = false;
};

async function load() {
  try {
    if (!await hello()) { closed = 'Open knet from the Start menu to use this page.'; return render(); }
    D.state = await ask('state', 'state', 4000);
    D.gone = false; D.why = null; fails = 0;
    heard();
  } catch (e) {
    if (e instanceof Refused) { closed = e.message; return render(); }
    D.why = e.said ? e.message : '';
    if (++fails >= 2) { D.gone = true; ui.menu = null; }
    return render();
  }
  const want = [];
  const page = ui.page;
  if (stale.servers || (page === 'servers' && tick % 3 === 0)) want.push(take('servers', 'servers'));
  if (stale.rules || (page === 'rules' && tick % 3 === 0)) want.push(take('rules', 'rules'));
  if (stale.settings) want.push(take('settings', 'settings'));
  if (stale.free || ((ui.menu === 'server' || page === 'servers' || D.free?.loading) && tick % 3 === 0)) want.push(take('free', 'free').then(needList));
  if (page === 'home' || page === 'connections') want.push(take('conns', 'connections').then(rates));
  if (page === 'home') want.push(take('history', 'history'));
  if (page === 'addresses' || (page === 'home' && D.state.status === 'on')) want.push(take('addresses', 'addresses'));
  if (D.state.last_event !== seenEvent) want.push(events());
  // One drawing per round, unless a list is slow to come.
  const soon = setTimeout(render, 150);
  await Promise.allSettled(want);
  clearTimeout(soon);
  render();
}
async function events() {
  const last = D.state.last_event;
  let got;
  try { got = await ask('events', 'events?after=' + (D.events.at(-1)?.n || 0)); }
  catch (e) { D.err.events = e.message; throw e; }
  delete D.err.events;
  D.events = D.events.concat(got).slice(-200);
  seenEvent = last;
}
// Somebody looks at a list that is not there yet: get it, but do not go on asking.
let asked = 0;
function needList() {
  const F = D.free;
  if (F.countries.length || F.loading || F.says || !(ui.menu === 'server' || ui.page === 'servers') || Date.now() - asked < 61000) return;
  asked = Date.now();
  ACT.freeLoad();
}
let before = { t: 0, c: {} };
function rates() {
  const t = performance.now(), c = {}, dt = (t - before.t) / 1000;
  if (dt < 0.6) return;
  D.rates = {};
  for (const x of D.conns.open) {
    c[x.id] = x.down + x.up;
    if (before.c[x.id] !== undefined && dt < 4) D.rates[x.id] = (c[x.id] - before.c[x.id]) / dt;
  }
  before = { t, c };
}
// One round of asking at a time; a request made meanwhile runs right after.
function refresh() {
  if (running) { again = true; return running; }
  running = load().finally(() => { running = null; if (again) { again = false; return refresh(); } });
  return running;
}
function poll() {
  if (closed) return;
  refresh().finally(() => setTimeout(() => { tick++; poll(); }, 1000));
}

// `calm`: what is going on shows on the page already, so nothing has to say "Waiting".
async function send(method, path, body, limit, calm) {
  let waited = false;
  const slow = calm ? 0 : setTimeout(() => { waited = true; toast('Waiting for knet to answer.'); }, 700);
  const done = () => { clearTimeout(slow); if (waited) patch($('#toast'), []); };
  try {
    const r = await call(method, path, body, limit);
    stale.rules = stale.servers = stale.settings = true;
    done();
    refresh();
    return r;
  } catch (e) {
    done();
    toast(e.message, null, true);
    refresh();
    return null;
  }
}
const put = (body) => send('PUT', 'settings', body);
// The same choice while knet is on takes effect at once, and otherwise waits for the switch.
const change = (what) => (M.wanted(D) && !D.gone ? send('POST', 'connect', what) : put(what));

/* ---------- rules ---------- */
async function setRule(kind, match, action, quiet) {
  if (!match) return;
  const old = D.rules?.[kind + 's'].find((r) => r.match === match)?.action ?? null;
  const key = kind + '|' + match;
  if (!(key in ui.undo)) ui.undo[key] = old;
  if (!(await send('POST', 'rules', { kind, match, action })) || quiet) return;
  const words = { tunnel: 'goes through the tunnel', direct: 'goes direct and shows your home address', block: 'is blocked' };
  toast(`${match} ${words[action]} from now on.`, () => restore(kind, match, old));
}
async function restore(kind, match, action) {
  delete ui.undo[kind + '|' + match];
  if (action) return send('POST', 'rules', { kind, match, action });
  await refresh();
  const r = D.rules[kind + 's'].find((x) => x.match === match);
  if (r) return send('POST', 'rules/remove', { id: r.id });
}

/* ---------- tools ---------- */
async function runTool(name) {
  const needs = P.TOOLS[name][2];
  const host = (ui.form['t' + name] || '').trim();
  if (needs && !host) { render(); $('[data-k=target]')?.focus(); return; }
  if (D.jobs[name]?.state === 'running') return;
  const job = (D.jobs[name] = { state: 'running', progress: 0 });
  render();
  const r = await send('POST', 'tools/' + name, needs ? { host } : {});
  if (!r) { job.state = 'failed'; job.says = 'It could not start. Try again.'; return render(); }
  job.id = r.job;
  const step = async () => {
    if (D.jobs[name] !== job) return;
    try { Object.assign(job, await call('GET', 'jobs/' + job.id)); }
    catch (e) { job.state = 'failed'; job.says = e.message; }
    if (job.state === 'running') setTimeout(step, 400);
    else refresh();
    render();
  };
  step();
}

/* ---------- files of another VPN service ---------- */
async function addFiles(files) {
  if (!files.length || ui.busy || D.gone) return;
  ui.page = 'servers'; ui.add = 'way'; ui.busy = 'way'; ui.wayError = []; ui.login = null; ui.menu = null; render();
  const added = [], wrong = [], locked = [], taken = (D.servers || []).map((v) => v.name);
  for (const f of files) {
    try {
      if (f.size > 60000) throw new Error('This is not a WireGuard or OpenVPN file.');
      const text = await f.text(), name = M.wayName(f.name, text, taken);
      try {
        const v = await call('POST', 'servers/way', { text, name });
        taken.push(v.name); added.push(v.name);
      } catch (e) {
        // One user name and password open all files of one service, so it is asked once.
        if (e.needs !== 'login') throw e;
        taken.push(name); locked.push({ text, name });
      }
    } catch (e) { wrong.push(`${f.name}: ${e.message}`); }
  }
  ui.busy = null; ui.wayError = wrong; stale.servers = true;
  if (locked.length) { ui.login = locked; ui.loginError = ''; }
  if (!wrong.length && !locked.length) ui.add = '';
  if (added.length) toast(added.length === 1 ? `${added[0]} was added.` : `${added.length} servers were added.`);
  render(); refresh();
  if (locked.length) $('[data-k=wuser]')?.focus();
}
// Dropped anywhere. Without this the browser would open the file instead of the page.
for (const kind of ['dragover', 'drop']) document.addEventListener(kind, (e) => {
  if (!e.dataTransfer?.types.includes('Files')) return;
  e.preventDefault();
  if (kind === 'drop' && D.state && !closed) addFiles([...e.dataTransfer.files]);
});

/* ---------- what each control does ---------- */
function go(page) {
  if (ui.page !== page) { ui.page = page; ui.sel = null; ui.q = ''; ui.hold = null; $('#main').scrollTop = 0; }
  ui.menu = null;
  render(); refresh();
}
let selFrom = null;
function select(sel, el) {
  const same = sel && ui.sel && JSON.stringify(sel) === JSON.stringify(ui.sel);
  if (sel && !same) selFrom = el?.closest('[data-k]')?.dataset.k;
  ui.sel = same ? null : sel;
  render();
  if (!ui.sel && selFrom && document.activeElement === document.body) $(`#main [data-k="${CSS.escape(selFrom)}"]`)?.focus();
}
const two = (arg) => [arg.slice(0, arg.indexOf('|')), arg.slice(arg.indexOf('|') + 1)];
const conn = (id) => D.conns?.open.concat(D.conns.recent).find((c) => c.id === +id);
const copy = (text) => navigator.clipboard.writeText(text).then(() => toast('Copied.'), () => toast('Windows did not allow copying. Select the text and press Ctrl C.', null, true));

// The knob moves under the finger; everything else waits for what knet says.
async function turn(path, body) {
  if (path === 'connect' && M.free(D) && !(await mayUse(M.chosen(D), true))) return null;
  ui.turning = path === 'connect'; ui.turnEnd = Date.now() + 4000;
  render();
  const r = await send('POST', path, body, undefined, true);
  if (!r) { ui.turning = null; render(); }
  return r;
}
// Before the first free server: who runs it and what that means, once for Riseup and once
// for the volunteers. `now`: it is about to be used, not only chosen.
async function mayUse(code, now) {
  if (!D.settings) return true;
  if (code && M.ofStrangers(D, code)) return D.settings.volunteers || ((await strangers(M.landName(D, code), true)) && !!(await put({ volunteers: true })));
  return !now || D.settings.riseup || ((await riseup()) && !!(await put({ riseup: true })));
}
const shut = (name) => { if (!ui.menu) return; ui.menu = null; render(); $(`[data-k="menu:${name}"]`)?.focus(); };
const ACT = {
  go,
  toggle() {
    if (D.gone) return;
    // Lifting the block takes two presses, so a stray one does not.
    if (M.phase(D) === 'blocked' && !(Date.now() - ui.armed < 5000)) {
      ui.armed = Date.now();
      return toast('Click again, or press Ctrl Enter again, to restore your normal connection.');
    }
    ui.armed = 0;
    patch($('#toast'), []);
    // knet can have given up (not wanted) while it still blocks: the switch then lifts the block
    if (M.wanted(D) || M.phase(D) === 'blocked') return turn('disconnect');
    return turn('connect', {});
  },
  async keep() {
    if (await send('POST', 'keep', {})) { toast('Kept. knet stays on until you turn it off.'); $('.big, .power')?.focus(); }
  },
  restore: () => send('POST', 'restore', {}),
  connect: () => turn('connect', {}),
  connectBrowsers: () => turn('connect', { mode: 'browsers' }),
  disconnect: () => turn('disconnect'),
  retry: () => refresh(),
  async newAddress() {
    if (D.gone || M.phase(D) !== 'on') return toast(D.gone ? 'knet is not answering.' : 'Turn knet on first.');
    if (M.free(D)) {
      if (!D.state.address.can_move) return toast(`There is no other free server in ${M.the(M.here(D))} right now.`);
      ui.sel = null;
      return send('POST', 'address/new', undefined, 60000, true);
    }
    if (!M.generates(D)) return toast('This server has one address only.');
    if (await send('POST', 'address/new')) toast(D.settings?.close_on_new ? 'New address. Open connections were closed.' : 'New address. Open connections keep the old one until they end.');
  },
  copyAddress() {
    const shown = $('.addr .v6:not(.plain)');
    return shown ? copy(shown.getAttribute('aria-label') || shown.textContent) : toast('There is no address to copy yet.');
  },
  copy,
  check() { toast('Checking what sites see.'); runTool('leaks'); },
  mode(m) { shut('mode'); if (D.state.mode !== m && !D.gone) { if (ui.sel?.type === 'how') ui.sel = null; change({ mode: m }); } },
  // The timer's minutes are set in the same menu, so it stays open for them.
  choice(c) { if (c !== 'timer') shut('choice'); if (D.state.address.choice !== c && !D.gone) put({ choice: c }); },
  // A country of the free servers, "" for the fastest.
  async land(code) {
    const here = ui.page === 'home';
    if (here) shut('server');
    if (D.gone || (M.free(D) && M.chosen(D) === code && !M.elsewhere(D))) return;
    if (!(await mayUse(code, M.wanted(D))) || !(await change({ server: 'free', country: code })) || here || M.wanted(D)) return;
    toast(`Next time knet turns on, sites see ${code ? M.the(M.landName(D, code)) : 'the country that answers quickest' + (D.free?.home_name ? `, outside ${M.the(D.free.home_name)}` : '')}.`, null, false, ['Turn on', 'connect']);
  },
  strangers: () => strangers('', false),
  move(min) { shut('move'); if (D.settings?.move_minutes !== +min && !D.gone) put({ move_minutes: +min }); },
  async freeLoad() {
    if (ui.busy || D.gone) return;
    ui.busy = 'free'; render();
    try { const F = await call('POST', 'free/load', {}, 60000); if (SHAPE.free(F)) D.free = F; }
    catch (e) { D.free = { at: 0, countries: [], ...D.free, loading: false, says: e.message }; }
    ui.busy = null; render();
  },
  // The files that need a user name and a password, all with the same one.
  async login() {
    const user = (ui.form.wuser || '').trim(), pass = ui.form.wpass || '';
    if (!user || !pass) return $(user ? '[data-k=wpass]' : '[data-k=wuser]')?.focus();
    ui.busy = 'login'; ui.loginError = ''; render();
    const left = [], added = [];
    for (const f of ui.login) {
      try { added.push((await call('POST', 'servers/way', { ...f, user, pass })).name); }
      catch (e) { left.push(f); ui.loginError = e.message; }
    }
    ui.busy = null; stale.servers = true;
    if (left.length) ui.login = left; else { ui.login = null; ui.add = ''; ui.form.wuser = ''; }
    ui.form.wpass = '';
    if (added.length) toast(added.length === 1 ? `${added[0]} was added.` : `${added.length} servers were added.`);
    render(); refresh();
  },
  loginCancel() { ui.login = null; ui.form.wuser = ui.form.wpass = ''; ui.loginError = ''; render(); },
  pause(min) { ui.menu = null; return send('POST', 'pause', { minutes: +min }); },
  later(what) { ui.later[what] = true; render(); },
  more(key) { ui.more[key] = !ui.more[key]; render(); },
  async approve() {
    toast('Windows is asking. Choose Yes.');
    if (await send('POST', 'service/install', {}, 150000)) toast('Done. knet will not need to ask again.');
  },
  async unapprove() { if (await send('POST', 'service/remove', {}, 150000)) toast('Removed. Windows asks again each time.'); },
  // knet takes the network it is on for a trusted one when this setting goes on. Here it is not.
  async guard() {
    // whose servers they are comes before anything is changed
    if (M.free(D) && !(await mayUse(M.chosen(D), true))) return;
    if (!D.settings.auto_on && !(await send('PUT', 'settings', { auto_on: true }))) return;
    if (await send('POST', 'network/known', { known: false }) && await send('POST', 'connect', {})) toast('knet now turns on by itself on every new network. Settings has the switch.');
  },
  async known(yes) { if (await send('POST', 'network/known', { known: yes === 'yes' })) toast(yes === 'yes' ? 'Trusted. knet leaves this network as it is.' : 'No longer trusted.'); },
  async useServer(id) {
    shut('server');
    if (D.state.server?.id === id || (id === 'free' && !(await mayUse(D.settings?.country, M.wanted(D))))) return;
    return change({ server: id });
  },
  menu(name) {
    ui.menu = ui.menu === name ? null : name; ui.find = '';
    render();
    if (!ui.menu) return;
    const row = $('.menu [aria-checked=true], .menu [aria-pressed=true]');
    row?.scrollIntoView({ block: 'nearest' });
    ($('.menu input[type=search]') || row || $('.menu button'))?.focus({ preventScroll: true });
    if (name === 'server') refresh();
  },
  station: (id, el) => select({ type: 'station', id }, el),
  how: (_, el) => { ui.menu = null; select({ type: 'how' }, el); },
  subject(arg, el) { const [type, name] = two(arg); select({ type, name }, el); },
  pickConn: (id, el) => select({ type: 'conn', id: +id }, el),
  sel: () => select(null),
  close(id) { ui.hold = ui.hold?.filter((x) => x !== +id) ?? null; return send('POST', 'connections/close', { id: +id }); },
  async closeOf(arg) {
    const [kind, name] = two(arg);
    const list = D.conns.open.filter((c) => (kind === 'program' ? c.program : c.host) === name);
    await Promise.all(list.map((c) => call('POST', 'connections/close', { id: c.id }).catch(() => null)));
    toast(`${M.plural(list.length, 'connection')} closed.`); refresh();
  },
  async closeAll() { ui.hold = null; if (await send('POST', 'connections/close', { all: true })) toast('All connections closed.'); },
  async ruleSite(arg) {
    const [action, id] = two(arg); const c = conn(id);
    if (!c) return;
    await setRule('site', c.host, action, true);
    // A program rule wins, so a change for the site alone would do nothing: say so.
    if (M.ruleFor(D, c.program, c.host)?.kind === 'program') toast(`${c.program} has its own rule, and that wins. Change it on the Rules page.`);
  },
  rule(arg) { const [kind, rest] = two(arg); const [action, match] = two(rest); setRule(kind, match, action); },
  undo(id) {
    for (const kind of ['program', 'site']) {
      const r = D.rules?.[kind + 's'].find((x) => String(x.id) === id);
      if (r) return restore(kind, r.match, ui.undo[kind + '|' + r.match]);
    }
  },
  async removeRule(id) {
    for (const kind of ['program', 'site']) {
      const r = D.rules[kind + 's'].find((x) => String(x.id) === id);
      if (r && await send('POST', 'rules/remove', { id: r.id })) return toast('Rule removed.', () => send('POST', 'rules', { kind, match: r.match, action: r.action }));
    }
  },
  async addRule(kind) {
    let match = (ui.form['new' + kind] || '').trim();
    // A pasted web address: only the site's name can ever match.
    if (kind === 'site') match = match.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').split(/[/?#]/)[0].replace(/^.*@/, '').replace(/^([^:]*):\d*$/, '$1');
    if (!match) return $(`[data-k=${kind}] [data-k=new]`).focus();
    if (await send('POST', 'rules', { kind, match, action: ui.form['act' + kind] || 'direct' })) { ui.form['new' + kind] = ''; render(); }
  },
  trackers: () => send('POST', 'rules/trackers', { on: !D.rules.trackers.on }),
  async trackersUpdate() {
    ui.busy = 'trackers'; render();
    const r = await send('POST', 'rules/trackers', { update: true }, 60000);
    ui.busy = null; if (r) toast('The tracker list is up to date.'); render();
  },
  tool(name) { ui.tool = name; render(); },
  runTool(name) { ui.tool = name; if (ui.page !== 'tools') go('tools'); runTool(name); },
  stopTool(name) { const job = D.jobs[name]; delete D.jobs[name]; render(); if (job?.id !== undefined) send('POST', `jobs/${job.id}/stop`); },
  addServer(tab) { ui.sel = null; ui.login = null; ui.add = ui.add === tab ? '' : tab; ui.pairError = ''; ui.wayError = []; ui.installNote = ''; ui.page = 'servers'; render(); refresh(); if (tab === 'code') $('[data-k=code]')?.focus(); },
  async fastest() {
    shut('server');
    if (D.gone || ui.busy) return;
    ui.busy = 'fastest'; render();
    toast('Asking each country.');
    const v = await send('POST', 'servers/fastest', undefined, 40000);
    ui.busy = null; render();
    if (!v || (D.state.server?.id !== v.id && !(await change({ server: v.id })))) return;
    toast(`${v.name} is the fastest now: it answered in ${v.latency_ms} ms.`);
  },
  async pair() {
    const code = (ui.form.code || '').trim();
    if (!code) return $('[data-k=code]').focus();
    ui.busy = 'pair'; ui.pairError = ''; render();
    try {
      const sv = await call('POST', 'servers/pair', { code, name: (ui.form.name || '').trim() || undefined });
      ui.add = ''; ui.form.code = ui.form.name = ''; stale.servers = true;
      toast(`${sv.name} was added.`);
    } catch (e) { ui.pairError = e.message; }
    ui.busy = null; render(); refresh();
  },
  async install() {
    const { host = '', user = '', port = '' } = ui.form;
    if (!host.trim()) return $('[data-k=host]').focus();
    if (await send('POST', 'servers/install', { host: host.trim(), user: user.trim() || 'root', port: +port || 22 })) { ui.installNote = 'The window is open. Follow it, then come back here.'; render(); }
  },
  renameStart(id) { ui.renaming = id; ui.form.rename = D.servers.find((v) => v.id === id).name; render(); $('[data-k=rename]').select(); },
  renameCancel() { ui.renaming = null; render(); },
  async rename(id) {
    const name = (ui.form.rename || '').trim();
    if (name && !(await send('POST', 'servers/rename', { id, name }))) return;
    ui.renaming = null; render();
  },
  async removeServer(id) {
    const v = D.servers.find((x) => x.id === id), off = v && M.inUse(D, v);
    if (await send('POST', 'servers/remove', { id })) toast(`${v?.name} was removed from knet${off ? ', so knet turned off' : ''}.${v?.kind === 'way' ? '' : ' The server itself still runs.'}`);
  },
  async test(id) {
    ui.tested[id] = 'Testing'; render();
    const r = await send('POST', 'servers/test', { id }, 30000);
    ui.tested[id] = r ? r.says : ''; render();
  },
  async flip(key) {
    const on = !D.settings[key];
    if (on && ((key === 'volunteers' && !(await strangers('', true))) || (key === 'riseup' && !(await riseup())))) return;
    return put({ [key]: on });
  },
  async quit() { if (await send('POST', 'quit')) { closed = 'knet has closed. You can close this window.'; render(); } },
  table() { ui.table = !ui.table; render(); },
  filter(f) { ui.filter = f; ui.hold = null; render(); },
  dismiss: () => patch($('#toast'), []),
  offer(act) { patch($('#toast'), []); return ACT[act](); },
  palette: () => palette(commands()),
  toastUndo() { patch($('#toast'), []); toastUndo?.(); },
};

function commands() {
  const go2 = (act, arg) => () => ACT[act](arg);
  return [
    [M.wanted(D) ? 'Turn knet off' : 'Turn knet on', 'Ctrl Enter', go2('toggle')],
    ...(M.phase(D) === 'on' && !D.state.trial ? M.PAUSES.map(([m, n]) => ['Pause: ' + n, '', go2('pause', m)]) : []),
    ['Get a new address', 'N', go2('newAddress')],
    ['Copy the address shown on home', '', () => { go('home'); ACT.copyAddress(); }],
    ['Free server: the fastest', '', go2('land', '')],
    ...(D.free?.countries || []).map((c) => ['Free server: ' + M.landName(D, c.code), '', go2('land', c.code)]),
    ['Get the list of free servers again', '', () => { go('servers'); ACT.freeLoad(); }],
    ...Object.entries(M.MODES).map(([k, v]) => ['Send through knet: ' + v[0], '', go2('mode', k)]),
    ...(M.free(D) ? Object.entries(M.MOVES).map(([k, v]) => ['New address: ' + v, '', go2('move', k)])
      : D.state.address.can_generate ? Object.entries(M.CHOICES).map(([k, v]) => ['Change addresses: ' + v[0], '', go2('choice', k)]) : []),
    ...(D.servers || []).filter((v) => v.kind !== 'free').map((v) => ['Use server: ' + v.name, '', go2('useServer', v.id)]),
    ...(M.ways(D).length > 1 ? [['Use the fastest of your files', '', go2('fastest')]] : []),
    ['Add a file from another VPN service', '', () => { go('servers'); if (ui.add !== 'way') ACT.addServer('way'); }],
    ['Add a server you rent', '', () => { go('servers'); if (ui.add !== 'code') ACT.addServer('code'); }],
    ...Object.entries(P.TOOLS).map(([k, t]) => ['Run: ' + t[0], '', go2('runTool', k)]),
    ...PAGES.map(([id, name], i) => ['Go to ' + name, String(i + 1), () => go(id)]),
    ...P.SETTINGS.flatMap((g) => g[1]).filter((s) => s[3] === 'sw' && D.settings).map(([key, name]) => [(D.settings[key] ? 'Switch off: ' : 'Switch on: ') + name, 'setting', go2('flip', key)]),
    ...(D.rules ? [['Block known trackers: ' + (D.rules.trackers.on ? 'switch off' : 'switch on'), 'setting', go2('trackers')]] : []),
  ];
}

/* ---------- input ---------- */
document.addEventListener('click', (e) => {
  if (ui.menu && !e.target.closest('.picker')) { ui.menu = null; render(); }
  const el = e.target.closest('[data-act]');
  if (!el || el.disabled || el.closest('#layer')) return;
  const { act, arg } = el.dataset;
  // The second half of a double click is not a second decision.
  if ((act === 'toggle' || act === 'keep' || ui.sure === `${act}:${arg ?? ''}`) && e.detail > 1) return;
  if (act === 'sure') {
    ui.sure = arg; render();
    $(`#main [data-k="${CSS.escape(arg)}"]`)?.focus();
    return setTimeout(() => { if (ui.sure === arg) { ui.sure = null; render(); } }, 5000);
  }
  ui.sure = null;
  ACT[act]?.(arg, el);
});
document.addEventListener('submit', (e) => {
  e.preventDefault();
  const { submit, arg } = e.target.dataset;
  ACT[submit]?.(arg);
});
document.addEventListener('input', (e) => {
  const { in: kind, arg } = e.target.dataset;
  if (kind === 'q') { ui.q = e.target.value; ui.hold = null; render(); }
  if (kind === 'find') { ui.find = e.target.value; render(); $('.scroll')?.scrollTo(0, 0); }
  if (kind === 'form') ui.form[arg] = e.target.value;
});
document.addEventListener('change', (e) => {
  const { change: kind, arg } = e.target.dataset;
  if (!kind) return;
  if (kind === 'files') { const files = [...e.target.files]; e.target.value = ''; return addFiles(files); }
  if (kind === 'dns') return e.target.value.trim() && put({ dns: e.target.value.trim() });
  if (arg === 'dns') {
    ui.otherDns = e.target.value === 'other'; delete ui.form.dns;
    if (ui.otherDns) { render(); return $('[data-k=dns]')?.focus(); }
  }
  const n = e.target.type === 'number', value = n ? Math.min(+e.target.max, Math.max(+e.target.min, Math.round(+e.target.value || +e.target.min))) : e.target.value;
  if (n) e.target.value = value;
  put({ [kind === 'minutes' ? 'minutes' : arg]: arg === 'move_minutes' ? +value : value });
});

// Lists stand still while the pointer or the keyboard is in them.
function still(e) {
  const on = e.target.closest?.('.lrows, .rows') || $('#main :is(.lrows, .rows):is(:hover, :focus-within)');
  const hold = on ? ui.hold || rowsNow().map((r) => +r.dataset.row) : null;
  if (!hold === !ui.hold) return;
  ui.hold = hold;
  if (D.state) render();
}
document.addEventListener('pointerover', still);
document.addEventListener('focusin', still);
// The list of countries closes when the keyboard leaves it.
document.addEventListener('focusin', (e) => { if (ui.menu === 'server' && !e.target.closest('[data-k="p:server"], #layer')) { ui.menu = null; render(); } });
document.documentElement.addEventListener('pointerleave', () => { ui.hold = null; });
document.addEventListener('focusout', (e) => { if (e.target.dataset?.k === 'plot' && ui.hover !== null) queueMicrotask(() => hover(null)); });

const hover = (i) => { if (ui.hover !== i) { ui.hover = i; render(); } };
document.addEventListener('pointermove', (e) => { const svg = e.target.closest?.('.plot svg'); if (svg) hover(hoverAt(svg, e.clientX)); else if (ui.hover !== null && !e.target.closest?.('.plot') && document.activeElement?.dataset?.k !== 'plot') hover(null); });

// The country on the same line in the next column.
function beside(rows, row, dir) {
  const box = (r) => r.getBoundingClientRect(), at = box(row), gap = (r) => (box(r).left - at.left) * dir;
  return rows.filter((r) => Math.abs(box(r).top - at.top) < 5 && gap(r) > 5).sort((a, b) => gap(a) - gap(b))[0];
}
// The browser's own menu can only do harm here (Back, Reload), unless there is text to copy or paste.
document.addEventListener('contextmenu', (e) => {
  if (!e.target.closest('input, textarea') && getSelection().isCollapsed) e.preventDefault();
});
document.addEventListener('keydown', (e) => {
  const mod = e.ctrlKey || e.metaKey, t = e.target;
  // Keep gets the keyboard by itself: a key still held down must not press it.
  if (e.repeat && (e.key === 'Enter' || e.key === ' ') && t.dataset?.act === 'keep') return e.preventDefault();
  // Loaded again the page would have no key: ask knet again instead.
  if (e.key === 'F5' || (mod && e.key.toLowerCase() === 'r')) { e.preventDefault(); return refresh(); }
  if (!D.state || closed || t.closest('#layer')) return;
  if (mod && e.key.toLowerCase() === 'k') { e.preventDefault(); ui.menu = null; render(); return ACT.palette(); }
  if (e.key === 'Escape') {
    e.preventDefault();
    if (ui.menu) return shut(ui.menu);
    if (ui.renaming) return ACT.renameCancel();
    if (ui.sel) return select(null);
    if (ui.sure) { ui.sure = null; return render(); }
    if (t.matches('input, select')) return t.blur();
    return go('home');
  }
  if (mod && e.key === 'Enter') { e.preventDefault(); return e.repeat ? undefined : ACT.toggle(); }
  const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
  const field = t.closest('.menu, .page, .quick')?.querySelector('[data-in=find]');
  // From the field into the list and back, and typing goes on wherever you are in it.
  if (field && (t === field || t.matches('.land'))) {
    const rows = [...t.closest('.menu, .page, .quick').querySelectorAll('.land')], at = rows.indexOf(t);
    if (t === field && e.key === 'Enter') { e.preventDefault(); return ui.find.trim() && found(D).length ? rows[0]?.click() : undefined; }
    if (step) { e.preventDefault(); return (at + step < 0 ? field : rows[Math.min(at + step, rows.length - 1)])?.focus(); }
    if (at >= 0 && /^Arrow(Left|Right)$/.test(e.key)) { e.preventDefault(); return beside(rows, t, e.key === 'ArrowRight' ? 1 : -1)?.focus(); }
    if (at >= 0 && !mod && !e.altKey && e.key.length === 1 && e.key !== ' ') return field.focus();
  }
  if (ui.menu) {
    if (t.matches('input')) { if (e.key === 'Tab' && ui.menu !== 'server') { ui.menu = null; render(); } return; }
    if (step) { e.preventDefault(); const b = [...document.querySelectorAll('.menu button:not(:disabled)')]; b[(b.indexOf(document.activeElement) + step + b.length) % b.length].focus(); }
    if (e.key === 'Tab' && ui.menu !== 'server') { ui.menu = null; render(); }
    return;
  }
  if (mod || e.altKey || t.matches('input, select, textarea')) return;
  const side = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
  const down = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
  if (side && t.dataset.k === 'plot') { e.preventDefault(); return hover(Math.max(0, Math.min(299, (ui.hover ?? 299) + side * (e.shiftKey ? 30 : 5)))); }
  if (side && t.closest('.seg')) { e.preventDefault(); const b = [...t.closest('.seg').querySelectorAll('button:not(:disabled)')]; return b[(b.indexOf(t) + side + b.length) % b.length].focus(); }
  const row = t.closest('[data-row]');
  if (row) {
    const c = conn(row.dataset.row), rows = rowsNow(), k = e.key.toLowerCase();
    if (down) { e.preventDefault(); return rows[rows.indexOf(row) + down]?.focus(); }
    if (side) { e.preventDefault(); const b = [row, ...row.querySelectorAll('button')]; return b[Math.max(0, Math.min(b.length - 1, b.indexOf(t) + side))].focus(); }
    if (e.key === 'Enter' && t === row && c) { e.preventDefault(); return select({ type: 'site', name: c.host }, row); }
    if (c && k === 'x' && c.state === 'open') return ACT.close(c.id);
    if (c && k === 'd' && c.via !== 'direct') return ACT.ruleSite('direct|' + c.id);
    if (c && k === 'b' && c.via !== 'blocked') return ACT.ruleSite('block|' + c.id);
  }
  if (e.key === '/') { e.preventDefault(); if (ui.page !== 'connections') go('connections'); return $('[data-k=q]')?.focus(); }
  if (down === 1 && ui.page === 'connections' && !row) { e.preventDefault(); return rowsNow()[0]?.focus(); }
  if (e.key.toLowerCase() === 'n' && !e.repeat) return ACT.newAddress();
  if (e.key.toLowerCase() === 'c' && !e.repeat && !D.gone) { e.preventDefault(); if (ui.page !== 'home') go('home'); return ACT.menu('server'); }
  if (/^[1-8]$/.test(e.key)) go(PAGES[+e.key - 1][0]);
});
addEventListener('resize', () => { ui.menu = null; if (D.state) render(); });
// Words are as wide as they stay only when the font is there.
document.fonts.ready.then(() => { if (D.state) render(); });

/* ---------- start ---------- */
render();
poll();
