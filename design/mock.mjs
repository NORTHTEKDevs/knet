// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// A stand-in for knet.exe that plays its API, for the tests of the window. It also serves the web
// page the window was measured by (design/web, with ui/app.css and the font from ui).
//   node design/mock.mjs [--port 0] [--scenario on]
// Open the printed address. Another scenario: add ?scenario=name before the #,
// or GET /mock/set?scenario=name. All data here is made up.
import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const place = (name) => path.join(HERE, name === 'app.css' || name === 'fonts/inter.woff2' ? '../ui' : 'web', name);
const arg = (name, or) => { const i = process.argv.indexOf('--' + name); return i > 0 ? process.argv[i + 1] : or; };
export const SCENARIOS = ['first', 'off', 'connecting', 'on', 'apps', 'browsers', 'everything', 'timer', 'practice', 'asking', 'refused', 'blocked', 'lost', 'lost-apps', 'lost-everything', 'unreachable', 'empty', 'many', 'slow', 'gone', 'hostile',
  'trying', 'failed', 'switching', 'leftover', 'trial', 'trial-ending', 'trial-over', 'local', 'local-offline', 'part-missing', 'part-other', 'asking-first', 'asking-other', 'proxy-changed', 'helper-stopped', 'long', 'bare', 'break', 'approve', 'new-network', 'ways', 'ways-off', 'ways-mute',
  'free', 'free-off', 'free-chosen', 'free-nl', 'free-connecting', 'free-elsewhere', 'free-volunteer', 'free-university', 'free-volunteer-off', 'free-everything', 'free-apps', 'free-loading', 'free-failed', 'free-old', 'free-half', 'free-many',
  'free-looking', 'free-unchecked', 'free-alone', 'free-trying', 'free-lost', 'free-blocked', 'free-moving', 'free-timer', 'free-offline', 'free-slow', 'free-none', 'free-placed', 'free-break', 'free-everything-off'];
const HEADERS = {
  'Content-Security-Policy': "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin', 'Cache-Control': 'no-store',
};
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
const KEY = randomBytes(16).toString('hex');

const now = () => Math.floor(Date.now() / 1000);
const hex4 = () => (randomBytes(2).readUInt16BE() | 1).toString(16);
const NET = '2001:db8:4c1f:7a02', LAP = '2001:db8:77:1';
const HOME6 = LAP + ':5e2a:91ff:fe3c:8d4', HOME4 = '198.51.100.7', SERVER4 = '203.0.113.24';
const gen = (net) => `${net}:${hex4()}:${hex4()}:${hex4()}:${hex4()}`;
const ip = (a, country) => ({ ip: a, country, city: null });
// The free servers: code, name, who runs them, how many, answer time in ms, city.
const LANDS = [['CA', 'Canada', 'riseup', 2, 246, 'Montreal'], ['FR', 'France', 'riseup', 9, 231, 'Paris'], ['NL', 'Netherlands', 'riseup', 3, 199, 'Amsterdam'], ['US', 'United States', 'riseup', 2, 214, 'Miami'],
  ['HU', 'Hungary', 'volunteer', 1], ['JP', 'Japan', 'volunteer', 50, 184], ['LV', 'Latvia', 'volunteer', 1], ['MX', 'Mexico', 'volunteer', 1], ['PT', 'Portugal', 'volunteer', 1], ['RO', 'Romania', 'volunteer', 1], ['KR', 'South Korea', 'volunteer', 29], ['SE', 'Sweden', 'volunteer', 1], ['TH', 'Thailand', 'volunteer', 2], ['GB', 'United Kingdom', 'volunteer', 3]];
const MORE = [['AR', 'Argentina'], ['AU', 'Australia'], ['AT', 'Austria'], ['BA', 'Bosnia and Herzegovina'], ['BR', 'Brazil'], ['CL', 'Chile'], ['CO', 'Colombia'], ['CZ', 'Czech Republic'], ['DK', 'Denmark'], ['DO', 'Dominican Republic'], ['EE', 'Estonia'], ['FI', 'Finland'], ['GE', 'Georgia'], ['DE', 'Germany'],
  ['HK', 'Hong Kong'], ['IN', 'India'], ['ID', 'Indonesia'], ['IT', 'Italy'], ['MY', 'Malaysia'], ['NZ', 'New Zealand'], ['NO', 'Norway'], ['PH', 'Philippines'], ['PL', 'Poland'], ['ES', 'Spain'], ['TW', 'Taiwan'], ['UA', 'Ukraine']].map(([c, n], i) => [c, n, 'volunteer', 1 + (i % 4), i % 5 ? undefined : 240 + i * 9]);
const entry = ([code, name, by, servers, ms = null]) => ({ code, name, by, servers, ms });
const FAILED = 'The list of free servers could not be fetched. Check that this PC is online and try again.';
const PROGRAMS = ['chrome', 'msedge', 'Code', 'Spotify', 'Discord', 'Steam', 'OneDrive', 'curl', 'Obsidian', 'Telegram'];
const SITES = ['example.com', 'news.example.org', 'mail.example.net', 'cdn.example.com', 'video.example.org', 'docs.example.net', 'api.example.com', 'shop.example.org', 'weather.example.net', 'music.example.com', 'updates.example.net', 'maps.example.org'];
const OVER = 'The minute was over without Keep, so knet turned itself off. Your normal connection is back.';
// Names and numbers as long and as large as they get.
const LONG = 'w'.repeat(60);
const LONGHOST = [63, 63, 63, 61].map((n, i) => 'abcd'[i].repeat(n)).join('.');
const HOSTILE = ['<img src=x onerror="window.pwned=1">.example', '"><script>window.pwned=1</script>', 'a-very-long-subdomain-that-goes-on-and-on.another-long-label.and-one-more.example.co.uk', '\u202Egnp.example', '{{constructor}}.example'];

let S, clock = null;

function reset(name = 'on') {
  clearTimeout(clock);  // what the last one was still doing
  S = {
    name, status: 'off', why: '', mode: 'browsers', server: 'hel', since: null, helper: 'off', slow: 0, gone: false, goneAfter: null,
    service: 'ready', network: { name: 'Home Wi-Fi', known: true, kind: 'wifi' }, breakEnd: null, wanted: false, retrying: false, holding: false, leftover: false, part: 'ready', trialEnd: null, changes: 1, huge: false,
    choice: 'site', minutes: 10, nextAt: null, current: gen(NET), used: 0, seen: { tunnel4: null, tunnel6: null, home4: ip(HOME4, 'US'), home6: ip(HOME6, 'US'), checked: now() - 40 },
    settings: { kill_switch: true, lan: 'direct', block_quic: true, dns: 'server', proxy_port: 1080, only_generated: false, close_on_new: false, start_with_windows: false, connect_on_start: false, keep_running: true, check_address: true, laptop_addresses: 0, try_first: true, auto_on: false, auto_next: true, country: '', volunteers: false, move_minutes: 0, riseup: true, look_for_updates: false },
    free: { at: now() - 5400, loading: false, says: '', home: 'US', home_name: 'United States', lands: LANDS }, at: '', by: '', sent: [],
    servers: [
      { id: 'free', name: 'Free servers', kind: 'free', host: '', port: 0, flags: 4, prefix: '', latency_ms: null, last_ok: now() - 7200 },
      { id: 'hel', name: 'Helsinki', kind: 'rented', host: 'helsinki.example.net', port: 443, flags: 7, prefix: NET + '::/64', latency_ms: 38, last_ok: now() - 120 },
      { id: 'laptop', name: 'This PC', kind: 'practice', host: '127.0.0.1', port: 20443, flags: 4, prefix: '', latency_ms: 1, last_ok: now() - 3600 },
    ],
    rules: { programs: [{ id: 1, match: 'Steam', action: 'direct', hits: 4 }], sites: [{ id: 2, match: 'bank.example.com', action: 'direct', hits: 2 }, { id: 3, match: 'ads.example.net', action: 'block', hits: 31 }], seen: [...PROGRAMS.slice(0, 6)], trackers: { on: true, count: 84213, updated: now() - 86400 * 3, blocked: 128 } },
    nextRule: 10, conns: [], recent: [], nextConn: 1, sites: new Map(), events: [], jobs: new Map(), nextJob: 1, up: [], down: [], installed: null,
  };
  event('info', 'knet started.');
  const on = (mode = 'browsers') => { S.mode = mode; up(); fill(34); };
  const lost = (mode, kill) => { on(mode); S.settings.kill_switch = kill; S.retrying = true; S.status = 'problem'; S.why = 'The server stopped answering.'; S.conns.forEach(end); S.conns = []; event('bad', 'The tunnel was lost.'); };
  ({
    first: () => { S.server = 'free'; S.settings.riseup = false; S.servers = S.servers.filter((s) => s.id !== 'hel'); S.servers[0].last_ok = 0; S.service = 'none'; S.free.home = S.free.home_name = ''; S.seen.home4 = S.seen.home6 = null; S.rules.sites = []; S.rules.programs = []; S.rules.seen = []; S.rules.trackers.blocked = 0; },
    off: () => {},
    connecting: () => { S.wanted = true; S.status = 'connecting'; },
    asking: () => { S.wanted = true; S.mode = 'everything'; S.status = 'connecting'; S.helper = 'asking'; },
    refused: () => { S.mode = 'everything'; S.status = 'problem'; S.helper = 'refused'; S.why = 'You did not approve the Windows question, so nothing changed.'; event('bad', 'Windows approval was refused. Nothing changed.'); },
    blocked: () => { lost('everything', true); S.status = 'blocked'; S.helper = 'on'; },
    lost: () => lost('browsers', false),
    'lost-apps': () => lost('apps', false),
    'lost-everything': () => { lost('everything', false); S.helper = 'on'; },
    unreachable: () => { S.wanted = S.retrying = true; S.status = 'problem'; S.why = 'Helsinki did not answer in 10 seconds. Check that it is running.'; S.servers[1].last_ok = now() - 7200; S.servers[1].latency_ms = null; event('warning', 'The server did not answer.'); },
    trying: () => { S.wanted = S.retrying = true; S.status = 'problem'; S.why = 'Helsinki did not answer in 10 seconds. Check that it is running.'; },
    failed: () => { S.status = 'problem'; S.why = 'Another program uses port 1080. Choose another in Settings.'; },
    'proxy-changed': () => { S.wanted = true; S.status = 'problem'; S.why = 'Windows no longer sends the browsers through knet. Turn knet off and on again.'; },
    'helper-stopped': () => { S.mode = 'everything'; S.wanted = true; S.status = 'problem'; S.why = 'The Windows part of knet stopped, so this PC uses its normal connection. Turn knet on again.'; },
    switching: () => { S.helper = 'on'; on('everything'); S.status = 'connecting'; S.since = null; },
    leftover: () => { S.mode = 'everything'; S.status = 'blocked'; S.leftover = true; },
    trial: () => { on('everything'); S.trialEnd = Date.now() + 60000; },
    'trial-ending': () => { on('everything'); S.trialEnd = Date.now() + 4000; },
    'trial-over': () => { S.mode = 'everything'; S.why = OVER; },
    local: () => { S.server = 'laptop'; S.settings.laptop_addresses = 8; on('everything'); },
    'local-offline': () => { S.server = 'laptop'; on('everything'); S.status = 'blocked'; S.why = 'There is no network. knet tries again by itself.'; S.conns.forEach(end); S.conns = []; },
    'part-missing': () => { S.part = 'missing'; },
    'part-other': () => { S.part = 'other'; S.mode = 'everything'; },
    'asking-first': () => { S.part = 'missing'; S.wanted = true; S.mode = 'everything'; S.status = 'connecting'; S.helper = 'asking'; },
    'asking-other': () => { S.part = 'other'; S.wanted = true; S.mode = 'everything'; S.status = 'connecting'; S.helper = 'asking'; },
    bare: () => { S.server = 'laptop'; S.servers = S.servers.filter((s) => s.id !== 'hel'); S.seen.home4 = S.seen.home6 = null; S.rules.programs = []; S.rules.sites = []; S.rules.seen = []; Object.assign(S.rules.trackers, { count: 0, updated: 0, blocked: 0 }); S.events = []; },
    long: () => {
      on(); S.huge = true;
      S.servers[1].name = LONG; S.servers[1].host = LONGHOST; S.servers[1].latency_ms = 987654321;
      S.conns = []; fill(200);
      S.conns.slice(0, 8).forEach((c, i) => { c.host = LONGHOST; c.program = LONG; c.down = c.up = 9e15 - i; });
      S.rules.seen.push(LONG); S.rules.programs.push({ id: 20, match: LONG + 'p', action: 'block', hits: 1e15 }); S.rules.sites.push({ id: 21, match: LONGHOST, action: 'direct', hits: 1e15 });
      Object.assign(S.rules.trackers, { count: 999999999999, blocked: 999999999999 });
      S.sites.set(LONGHOST, { address: gen(NET), since: now() }); S.used = 999999999;
      event('warning', `${LONG} did not answer at ${LONGHOST}.`);
    },
    on: () => on(), browsers: () => on(), apps: () => on('apps'), everything: () => { S.helper = 'on'; on('everything'); },
    timer: () => { S.choice = 'timer'; on(); },
    practice: () => { S.server = 'laptop'; S.settings.laptop_addresses = 8; on(); },
    empty: () => { up(); S.rules.seen = []; },
    many: () => { up(); fill(200); },
    break: () => { on(); pause(15); },
    approve: () => { S.service = 'none'; S.mode = 'everything'; },
    'new-network': () => { S.network = { name: 'Airport Free Wi-Fi', known: false, kind: 'wifi' }; },
    ways: () => { countries(); on(); }, 'ways-off': () => { countries(); },
    'ways-mute': () => { countries(); on(); S.why = 'Netherlands lets knet in, but nothing gets through it.'; event('bad', S.why); },
    slow: () => { on(); S.slow = 1500; },
    gone: () => { on(); S.goneAfter = 3; },
    hostile: () => { on(); S.conns.slice(0, HOSTILE.length).forEach((c, i) => { c.host = HOSTILE[i]; c.program = i === 0 ? '<b>bold</b>.exe' : c.program; c.down = 5e7 - i; }); S.rules.seen.push('<svg onload="window.pwned=1">'); S.rules.sites.push({ id: 9, match: HOSTILE[1], action: 'block', hits: 0 }); S.servers[1].name = '<i>Helsinki</i> with a name that is much longer than anybody would type'; },
    ...Object.fromEntries(Object.entries(FREE).map(([k, make]) => ['free' + k, () => { S.server = 'free'; S.servers = S.servers.filter((s) => s.id !== 'hel'); S.service = 'none'; make(on, lost); }])),
  }[name] || (() => on()))();
}
const SILENT = 'The free server in Amsterdam stopped answering. knet keeps trying to reach it.';
const FREE = {
  '': (on) => on(),
  '-off': () => {},
  '-chosen': () => { S.settings.country = 'NL'; },
  '-nl': (on) => { S.settings.country = 'NL'; on(); },
  '-connecting': () => { S.settings.country = 'NL'; S.wanted = true; S.status = 'connecting'; S.why = 'The free server in Amsterdam did not answer. Trying another one there.'; },
  '-elsewhere': (on) => { S.settings.country = 'NL'; S.at = 'FR'; on(); S.why = 'No free server in the Netherlands answers right now, so you leave from France.'; },
  '-volunteer': (on) => { S.settings.country = 'JP'; S.settings.volunteers = true; on(); },
  '-university': (on) => { S.settings.country = 'JP'; S.settings.volunteers = true; S.by = 'university'; on(); },
  '-volunteer-off': () => { S.settings.country = 'JP'; S.settings.volunteers = true; },
  // on a network knet has not seen, by somebody who was never asked about Riseup (no recorded state: for a test)
  '-new-network': () => { S.settings.riseup = false; S.network = { name: 'Airport Free Wi-Fi', known: false, kind: 'wifi' }; },
  '-everything': (on) => { S.helper = 'on'; on('everything'); },
  '-everything-off': () => { S.mode = 'everything'; },
  '-apps': (on) => on('apps'),
  '-loading': () => { Object.assign(S.free, { at: 0, loading: true, lands: [] }); },
  '-failed': () => { Object.assign(S.free, { at: 0, lands: [], says: FAILED }); },
  '-old': () => { S.free.at = now() - 86400 * 6; },
  '-half': () => { S.free.lands = LANDS.slice(0, 4); S.free.says = "The list of the volunteers' servers could not be fetched. Riseup's servers work without it."; },
  '-many': () => { S.free.lands = [...LANDS.slice(0, 4), ...[...LANDS.slice(4), ...MORE].sort((a, b) => (a[1] < b[1] ? -1 : 1))]; },
  '-looking': (on) => { on(); S.seen.tunnel4 = null; S.since = now() - 2; },
  '-unchecked': (on) => { S.settings.check_address = false; on(); S.seen.tunnel4 = null; S.since = now() - 400; },
  '-alone': (on) => { S.settings.country = 'SE'; S.settings.volunteers = true; on(); },
  '-trying': () => { S.wanted = S.retrying = true; S.status = 'problem'; S.why = 'No free server answered. This network may not let them through. knet keeps trying.'; },
  '-lost': (on, lost) => { S.settings.country = 'NL'; lost('browsers', false); S.why = SILENT; },
  '-blocked': (on, lost) => { S.settings.country = 'NL'; lost('everything', true); S.status = 'blocked'; S.helper = 'on'; S.why = SILENT; },
  '-moving': (on) => { S.settings.country = 'NL'; on(); S.status = 'connecting'; S.why = 'Changing to another free server.'; S.since = null; },
  '-timer': (on) => { S.settings.move_minutes = 10; on(); },
  '-offline': () => { S.wanted = S.retrying = true; S.status = 'problem'; S.why = 'This PC is not on a network. knet goes on as soon as it is.'; },
  // A web service takes the address for one of another country.
  '-placed': (on) => { S.settings.country = 'NL'; on(); S.seen.tunnel4.country = 'DE'; },
  // The first two servers do not answer.
  '-slow': () => {},
  // The chosen country is not in the list any more.
  '-none': () => { S.settings.country = 'SE'; S.settings.volunteers = true; S.free.lands = LANDS.slice(0, 6); },
  '-break': (on) => { on(); pause(15); },
};

const NOT_ASKED = 'The free servers belong to Riseup, a small non-profit. It can see your home address and which sites you visit. Turn knet on in its window and say yes once.';

// Free: where knet is while on, and which of the servers there.
const landAt = (code) => S.free.lands.find((l) => l[0] === code);
// Never the country the user is in already.
const abroad = () => S.free.lands.filter((l) => l[2] === 'riseup' && l[0] !== S.free.home);
const quickest = () => abroad().filter((l) => l[4]).sort((a, b) => a[4] - b[4])[0];
const freeNow = () => S.server === 'free';
const freeLand = () => landAt(S.at || S.settings.country) || (S.settings.country ? null : quickest());
const freeIp = () => ip('192.0.2.' + (10 + (randomBytes(1)[0] % 200)), freeLand()?.[0] || '');
const canMove = () => freeNow() && S.status === 'on' && (!S.settings.country || (freeLand()?.[3] || 0) > 1);
const wayOf = (id, name, host, ms) => ({ id, name, kind: 'way', host, port: 51820, flags: 4, prefix: '', latency_ms: ms, last_ok: ms === null ? 0 : now() - 60 });
function countries() { S.servers.splice(1, 0, wayOf('nl', 'Netherlands', '203.0.113.40', 148), wayOf('jp', 'Japan', '203.0.113.41', 96), wayOf('ch', 'Switzerland', '203.0.113.42', null)); S.server = 'nl'; S.service = 'none'; }
function event(kind, text) { S.events.push({ n: S.events.length + 1, at: now(), kind, text }); }
const server = () => S.servers.find((s) => s.id === S.server) || S.servers[0];
const practice = () => server().kind === 'practice';
const canGen = () => (practice() ? S.settings.laptop_addresses > 0 : !!(server().flags & 2));
const net = () => (practice() ? LAP : NET);
const newSeed = () => { S.sites.clear(); S.current = gen(net()); S.used = 0; if (S.status === 'on') S.conns.forEach((c) => (c.address = address(c.host, c.via))); };
function address(site, via) {
  if (via !== 'tunnel') return null;
  if (freeNow()) return null;
  if (!canGen() || S.choice === 'server') return practice() ? HOME6 : SERVER4;
  if (S.choice === 'connection') { S.used++; return (S.current = gen(net())); }
  if (S.choice !== 'site') { S.used = 1; return S.current; }
  if (!S.sites.has(site)) { S.sites.set(site, { address: gen(net()), since: now() }); S.used = S.sites.size; S.current = S.sites.get(site).address; }
  return S.sites.get(site).address;
}
function conn(i) {
  const program = PROGRAMS[(i * 3) % PROGRAMS.length], host = SITES[(i * 7 + 3) % SITES.length];
  const via = i % 9 === 4 || program === 'Steam' ? 'direct' : 'tunnel';
  return { id: S.nextConn++, program, host, port: i % 11 === 2 ? 80 : 443, via, why: via === 'direct' ? 'your rule' : '', address: address(host, via), up: ((i * 9973) % 300000) + 300, down: ((i * 48271) % 9000000) + 900, since: now() - ((i * 37) % 900) - 3, ended: null, state: 'open', says: '' };
}
function fill(n) {
  for (let i = 0; i < n; i++) S.conns.push(conn(i));
  for (let i = 0; i < 12; i++) { const c = conn(i + n); c.state = 'ended'; c.ended = now() - i * 9; S.recent.push(c); }
  for (let i = 0; i < 4; i++) { const c = conn(i + n + 12); Object.assign(c, { via: 'blocked', host: 'ads.example.net', state: 'failed', why: 'your rule', says: 'Blocked by your rule.', address: null, up: 0, down: 0, ended: now() - i * 31 }); S.recent.push(c); }
  const t = tick();
  S.down = Array.from({ length: 300 }, (_, i) => wave(t + i - 299)[0]);
  S.up = Array.from({ length: 300 }, (_, i) => wave(t + i - 299)[1]);
}
const tick = () => Math.round(Date.now() / 1000) % 100000;
const wave = (t) => { const d = Math.max(2e4, 1.3e6 + Math.sin(t / 14) * 8e5 + Math.sin(t / 3.8) * 4e5); return [Math.round(d), Math.round(d * 0.11 + 30000)]; };
function end(c) { c.state = 'ended'; c.ended = now(); S.recent.unshift(c); S.recent.length = Math.min(100, S.recent.length); }
function up() {
  S.wanted = S.holding = true; S.retrying = S.leftover = false; S.status = 'on'; S.why = ''; S.since = now(); if (S.mode === 'everything') S.helper = 'on';
  S.seen.tunnel4 = ip(practice() ? HOME4 : SERVER4, practice() ? 'US' : { nl: 'NL', jp: 'JP', ch: 'CH' }[S.server] || 'FI');
  S.seen.tunnel6 = ip(practice() ? HOME6 : NET + '::1', practice() ? 'US' : 'FI');
  S.nextAt = S.choice === 'timer' ? now() + S.minutes * 60 : null;
  if (freeNow()) {
    S.seen.tunnel4 = freeIp(); S.seen.tunnel6 = null; S.servers[0].last_ok = now();
    S.nextAt = S.settings.move_minutes ? now() + S.settings.move_minutes * 60 : null;
  }
  newSeed();
  event('good', freeNow() ? `The tunnel is up. Sites see ${freeLand()?.[5] ? freeLand()[5] + ', ' : ''}${freeLand()?.[1]}.` : 'The tunnel is up.');
}
// What a web service sees is known a moment after the tunnel is up.
const look = () => { const seen = S.seen.tunnel4; S.seen = { ...S.seen, tunnel4: null }; const at = S; setTimeout(() => { if (S === at && S.status === 'on') S.seen.tunnel4 = seen; }, 900).unref(); };
const the = (name) => (/^(Netherlands|United |Philippines)| Republic$/.test(name) ? 'the ' : '') + name;
// What the screen says while a free server is looked for.
function steps() {
  const land = freeLand(), first = S.settings.country ? `Looking for a free server in ${the(land?.[1] || S.settings.country)}.` : 'Looking for the fastest free server.', city = land?.[5] || the(land?.[1] || '');
  if (S.name === 'free-slow') return [first, `Trying a free server in ${city}.`, `The free server in ${city} did not answer. Trying another one there.`, `The free server in ${city} did not answer. Trying one in Paris.`];
  return land ? [first, `Trying a free server in ${city}.`] : [first];
}
// Another free server: in the chosen country, or for "fastest" the next good one anywhere.
function move() {
  if (!S.settings.country) { const all = abroad(); S.at = all[(all.indexOf(freeLand()) + 1) % all.length][0]; }
  S.conns.forEach(end); S.conns = []; S.status = 'connecting'; S.since = null; S.why = 'Changing to another free server.';
  clearTimeout(clock);
  clock = setTimeout(() => { up(); look(); fill(6); }, 700);
}
function off() {
  clearTimeout(clock);
  S.breakEnd = null;
  S.conns.forEach(end); S.conns = []; S.status = 'off'; S.why = ''; S.since = null; S.helper = 'off'; S.nextAt = null;
  S.wanted = S.retrying = S.holding = S.leftover = false; S.trialEnd = null;
  event('info', 'knet is off. Your normal connection is back.');
}
function pause(min) { const m = S.mode; off(); S.mode = m; S.breakEnd = Date.now() + min * 60000; event('info', `Paused for ${min} minutes.`); }
function connect(body) {
  S.breakEnd = null;
  clearTimeout(clock);
  const to = body.server || S.server, code = 'country' in body ? body.country : S.settings.country;
  if (to === 'free' && landAt(code)?.[2] === 'volunteer' && !S.settings.volunteers) throw new Bad(`The free servers in ${the(landAt(code)[1])} belong to volunteers. They can see your home address and which sites you visit, and they keep records. Allow servers of volunteers first.`);
  if (to === 'free' && landAt(code)?.[2] !== 'volunteer' && !S.settings.riseup) throw new Bad(NOT_ASKED);
  if (body.mode) S.mode = body.mode;
  if ('country' in body) { S.settings.country = body.country; S.at = S.by = ''; }
  if (body.server) { S.server = body.server; newSeed(); }
  if (body.mode || body.server) S.changes++;
  const tryIt = S.mode === 'everything' && S.settings.try_first && !(S.holding && S.helper === 'on');
  S.wanted = true; S.retrying = S.leftover = false;
  if (S.mode !== 'everything') S.trialEnd = null;
  S.conns.forEach(end); S.conns = []; S.status = 'connecting'; S.why = freeNow() ? steps()[0] : ''; S.since = null;
  S.helper = S.mode === 'everything' ? 'asking' : 'off';
  event('info', 'Connecting to the server.');
  const ms = S.name === 'free-slow' ? 6000 : S.mode === 'everything' ? 1200 : 500, at = S, words = freeNow() ? steps() : [];
  words.forEach((w, i) => i && setTimeout(() => { if (S === at && S.status === 'connecting') S.why = w; }, (i * ms) / words.length).unref());
  clock = setTimeout(() => {
    if (S.name === 'refused' && S.mode === 'everything') { S.status = 'problem'; S.wanted = false; S.helper = 'refused'; S.why = 'You did not approve the Windows question, so nothing changed.'; return; }
    if (S.name === 'unreachable') { S.retrying = true; S.status = 'problem'; S.helper = 'off'; S.why = `${server().name} did not answer in 10 seconds. Check that it is running.`; return; }
    if (S.name === 'free-slow' && !S.settings.country) S.at = 'FR';
    up(); if (freeNow()) look(); if (S.name !== 'empty') fill(S.name === 'many' ? 200 : 14);
    if (tryIt) S.trialEnd = Date.now() + 60000;
  }, ms);
}

// One second of pretend traffic.
setInterval(() => {
  if (!S) return;
  const live = S.status === 'on' && S.conns.length > 0;
  const [d, u] = live ? wave(tick()) : [0, 0];
  S.down.push(d); S.up.push(u); S.down = S.down.slice(-300); S.up = S.up.slice(-300);
  if (!live) return;
  S.conns.forEach((c, i) => { c.down += Math.round(d / (8 + i * 3)); c.up += Math.round(u / (8 + i * 3)); });
  if (freeNow()) { if (S.nextAt && now() >= S.nextAt) move(); return; }
  if (S.choice === 'timer' && S.nextAt && now() >= S.nextAt) { newSeed(); S.nextAt = now() + S.minutes * 60; }
}, 1000).unref();

const state = () => {
  if (S.trialEnd && Date.now() >= S.trialEnd) { off(); S.why = OVER; }
  if (S.breakEnd && Date.now() >= S.breakEnd) connect({});
  const d = S.down.at(-1) || 0, u = S.up.at(-1) || 0, sv = server(), fr = freeNow(), land = fr ? freeLand() : null, on = S.status === 'on', chosen = S.settings.country;
  return {
    version: '1.0.1', wanted: S.wanted, retrying: S.retrying, changes: S.changes, local: S.mode === 'everything' && practice(),
    trial: S.trialEnd ? { left: Math.max(1, Math.ceil((S.trialEnd - Date.now()) / 1000)) } : null, now: now(), status: S.status, why: S.why, mode: S.mode, since: S.since ? now() - S.since : 0,
    service: S.service, network: S.network, pause: S.breakEnd ? { left: Math.ceil((S.breakEnd - Date.now()) / 1000) } : null,
    server: { id: sv.id, name: !fr ? sv.name : on ? land[1] : chosen ? landAt(chosen)?.[1] || chosen : 'Fastest free server', kind: sv.kind, flags: sv.flags,
      country: fr && on ? land[0] : '', chosen_country: fr ? chosen : '', city: fr && on ? land[5] || '' : '', by: fr && on ? S.by || land[2] : '' },
    address: { choice: S.choice, minutes: S.minutes, next_at: S.nextAt, can_generate: canGen(), prefix: net() + '::', prefix_len: 64, current: fr ? '::' : S.current, used: fr ? 0 : S.used, can_move: canMove() },
    seen: S.seen,
    traffic: S.huge ? { up: 9e15, down: 9e15, up_rate: 9e12, down_rate: 9e12, open: S.conns.length, total: 9e12, blocked: 999999999999 } : { up: u * 100, down: d * 100, up_rate: u, down_rate: d, open: S.conns.length, total: S.nextConn - 1, blocked: S.rules.trackers.blocked },
    latency_ms: on ? (fr ? land[4] ?? 310 : sv.latency_ms) : null,
    proxy: { port: S.settings.proxy_port, listening: S.since !== null && S.mode !== 'everything' },
    protection: { helper: S.helper, kill_switch: S.settings.kill_switch, blocking: S.status === 'blocked', holding: S.holding, leftover: S.leftover, part: S.part },
    last_event: S.events.length,
  };
};
const settings = () => ({ mode: S.mode, server: S.server, choice: S.choice, minutes: S.minutes, ...S.settings });
const servers = () => S.servers.map((s) => ({ ...s, chosen: s.id === S.server }));

function pairError(code) {
  return /^knet1\.[\w-]{60,}$/.test(code || '') ? null : 'That code does not work. Copy the whole line that starts with knet1. and paste it again.';
}
function result(name, host) {
  const on = S.status === 'on' && !practice();
  if (name === 'leaks') return {
    ok: on, says: on ? 'No leak found for traffic that goes through knet.' : S.status === 'on' ? 'Practice setup: sites still see your home connection.' : 'knet is off, so sites see your home.',
    rows: [{ what: 'IPv4 address', through: on ? (freeNow() ? S.seen.tunnel4?.ip || '192.0.2.10' : SERVER4) : HOME4, without: HOME4, hidden: on }, { what: 'IPv6 address', through: on && freeNow() ? 'None' : (on ? NET : LAP) + ':\u2026', without: LAP + ':\u2026', hidden: on }, { what: 'Who looks up names', through: on ? (freeNow() ? 'Riseup' : 'Your server') : 'Your provider', without: 'Your provider', hidden: on }],
    note: on && S.mode !== 'everything' ? 'This checks only traffic that uses knet. Programs that do not use the proxy, and video calls inside web pages (WebRTC), still show your home address.' : null,
  };
  if (name === 'speed') return { through: S.status === 'on' ? { down_mbit: 186, up_mbit: 41, ms: 58 } : null, without: { down_mbit: 241, up_mbit: 48, ms: 14 } };
  if (name === 'addresses') return { addresses: Array.from({ length: 5 }, () => (S.status === 'on' && canGen() ? gen(net()) : HOME6)) };
  if (name === 'devices') return { devices: [{ name: 'Router', address: '192.168.1.1', note: 'Your way out' }, { name: 'This PC', address: '192.168.1.20' }, { name: 'Phone', address: '192.168.1.31' }, { name: '', address: '192.168.1.40' }] };
  if (name === 'ports') return { ports: [{ port: 80, use: 'Web', open: true }, { port: 443, use: 'Secure web', open: true }, { port: 22, use: 'Remote sign-in', open: false }] };
  if (name === 'dns') return { records: [{ kind: 'IPv4', value: '203.0.113.80' }, { kind: 'IPv6', value: '2001:db8:50::80' }] };
  if (name === 'trace') return { stops: [{ n: 1, address: '10.0.0.1', ms: 2 }, { n: 2, address: '198.51.100.1', ms: 9 }, { n: 3, address: null, ms: null }, { n: 4, address: '203.0.113.80', ms: 31 }] };
  return { times: [31, 33, 30, null] };
}
function job(j) {
  const progress = Math.min(1, (Date.now() - j.t) / j.ms);
  if (j.stopped) return { state: 'failed', progress, says: 'You stopped it.', result: null };
  if (progress < 1) return { state: 'running', progress, says: 'Working. This takes a few seconds.', result: null };
  if (/fail/.test(j.host)) return { state: 'failed', progress: 1, says: 'The site did not answer in 10 seconds. Check the name and try again.', result: null };
  if (j.name === 'leaks' && S.status === 'on' && freeNow()) S.seen.tunnel4 ||= freeIp();
  if (j.name === 'leaks' && S.status !== 'on') S.seen = { ...S.seen, home4: ip(HOME4, 'US'), home6: ip(HOME6, 'US'), checked: now() };
  return { state: 'done', progress: 1, says: 'Done.', result: (j.result ||= result(j.name, j.host)) };
}

class Bad extends Error { constructor(text, more) { super(text); this.more = more; } }
function api(method, route, body, query) {
  const k = method + ' ' + route;
  if (method !== 'GET') { S.sent.push([k, body]); S.sent = S.sent.slice(-12); }
  if (k === 'GET free') return { at: S.free.at, loading: S.free.loading, says: S.free.says, home: S.free.home, home_name: S.free.home_name, countries: S.free.lands.map(entry) };
  if (k === 'POST free/load') {
    if (S.name === 'free-failed') S.free.says = FAILED;
    else if (S.name !== 'free-loading') Object.assign(S.free, { at: now(), says: '', lands: S.free.lands.length > 4 ? S.free.lands : LANDS });
    return api('GET', 'free');
  }
  if (k === 'GET state') return state();
  if (k === 'GET history') return { step: 1, up: S.up, down: S.down };
  if (k === 'POST connect') { connect(body); return state(); }
  if (k === 'POST disconnect') { off(); return state(); }
  if (k === 'POST service/install') { S.service = 'ready'; return { service: S.service }; }
  if (k === 'POST service/remove') { S.service = 'none'; return { service: S.service }; }
  if (k === 'POST pause') { if (S.status !== 'on') throw new Bad('knet is not on.'); pause(body.minutes); return state(); }
  if (k === 'POST network/known') { S.network.known = !!body.known; return {}; }
  if (k === 'POST keep') { if (S.trialEnd) { S.trialEnd = null; S.settings.try_first = false; S.changes++; event('good', 'Kept.'); } return state(); }
  if (k === 'POST restore') { if (S.leftover) off(); return state(); }
  if (method !== 'GET' && /^(settings|rules|servers\/(pair|way|rename|remove))/.test(route)) S.changes++;
  if (k === 'POST address/new' && freeNow()) { if (!canMove()) throw new Bad(`There is no other free server in ${the(freeLand()[1])} right now. Choose another country, or try again in a few minutes.`); move(); return {}; }
  if (k === 'POST address/new') { newSeed(); if (S.choice === 'timer') S.nextAt = now() + S.minutes * 60; if (S.settings.close_on_new) { S.conns.forEach(end); S.conns = []; } event('info', 'New addresses from now on.'); return {}; }
  if (k === 'GET addresses') return { now: S.status !== 'on' || !canGen() || S.choice === 'server' ? [] : S.choice === 'site' ? [...S.sites].map(([site, v]) => ({ site, address: v.address, since: v.since, connections: S.conns.filter((c) => c.host === site).length })).reverse() : [{ site: 'All sites', address: S.current, since: S.since, connections: S.conns.length }], used: S.used };
  if (k === 'GET connections') return { open: S.conns, recent: S.recent };
  if (k === 'POST connections/close') { const hit = S.conns.filter((c) => body.all || c.id === body.id); S.conns = S.conns.filter((c) => !hit.includes(c)); hit.forEach(end); return {}; }
  if (k === 'GET settings') return settings();
  if (k === 'PUT settings') {
    for (const [key, v] of Object.entries(body)) {
      if (key === 'move_minutes' && ![0, 10, 30, 60].includes(v)) throw new Bad('Minutes until another free server must be 10, 30 or 60, or 0 for never.');
      if (key === 'move_minutes' && freeNow()) S.nextAt = v && S.status === 'on' ? now() + v * 60 : null;
      if (key === 'country') S.at = S.by = '';
      if (key === 'volunteers' && !v && landAt(S.settings.country)?.[2] === 'volunteer') { S.settings.country = S.at = S.by = ''; event('info', S.settings.riseup ? 'Servers of volunteers are off, so knet uses the fastest free server from now on.' : "Servers of volunteers are off. The other free servers are Riseup's: turn knet on and say yes once to use them."); if (S.wanted && S.settings.riseup) connect({}); else if (S.wanted) { off(); S.wanted = true; S.status = 'problem'; S.why = NOT_ASKED; } }
      if (key === 'riseup' && !v && S.wanted && freeNow() && landAt(S.settings.country)?.[2] !== 'volunteer') { off(); S.wanted = true; S.status = 'problem'; S.why = NOT_ASKED; }
      if (key === 'mode') S.mode = v; else if (key === 'server') { S.server = v; newSeed(); }
      else if (key === 'choice') { S.choice = v; S.nextAt = v === 'timer' && S.status === 'on' ? now() + S.minutes * 60 : null; newSeed(); }
      else if (key === 'minutes') { S.minutes = v; if (S.choice === 'timer' && S.status === 'on') S.nextAt = now() + v * 60; }
      else if (key === 'dns' && !/^(server|[\d.]+|[0-9a-f:]+)$/i.test(v)) throw new Bad('That is not an address. Use numbers like 9.9.9.9.');
      else if (key in S.settings) { if (key === 'auto_on' && v && !S.settings.auto_on) S.network.known = true; S.settings[key] = v; } else throw new Bad('knet does not know that setting.');
    }
    return settings();
  }
  if (k === 'GET servers') return servers();
  if (k === 'POST servers/pair') {
    const bad = pairError(body.code); if (bad) throw new Bad(bad);
    const s = { id: 's' + Date.now(), name: body.name || 'My server', kind: 'rented', host: 'new.example.net', port: 443, flags: 7, prefix: NET + '::/64', latency_ms: 41, last_ok: now() };
    S.servers.splice(1, 0, s); return { ...s, chosen: false };
  }
  if (k === 'POST servers/way') {
    const wg = /PrivateKey/.test(body.text) && /^Endpoint\s*=\s*(.+):\d+\s*$/m.exec(body.text || '')?.[1], ov = /<ca>/.test(body.text) && /^remote\s+(\S+)/m.exec(body.text || '')?.[1], host = wg || ov;
    if (!host) throw new Bad('That is not a WireGuard or OpenVPN file. Choose the .conf or .ovpn file you downloaded from your VPN service.');
    if (ov && /^auth-user-pass\s*$/m.test(body.text) && !(body.user && body.pass)) throw new Bad('This file needs a user name and a password.', { needs: 'login' });
    let s = S.servers.find((x) => x.host === host);
    if (!s) S.servers.splice(1, 0, s = wayOf('w' + S.nextRule++, body.name || 'VPN server', host, null));
    if (S.server === 'laptop' && !S.wanted) S.server = s.id;
    return { ...s, chosen: s.id === S.server };
  }
  if (k === 'POST servers/fastest') {
    const s = S.servers.filter((x) => x.kind === 'way' && x.latency_ms !== null).sort((x, y) => x.latency_ms - y.latency_ms)[0];
    if (!s) throw new Bad('None of them answered a quick test. Choose one yourself.');
    return { ...s, chosen: s.id === S.server };
  }
  if (k === 'POST servers/rename') { S.servers.find((s) => s.id === body.id).name = String(body.name).slice(0, 60); return {}; }
  if (k === 'POST servers/remove') { S.servers = S.servers.filter((s) => s.id !== body.id || ['practice', 'free'].includes(s.kind)); if (S.server === body.id) { off(); S.server = 'free'; } return {}; }
  if (k === 'POST servers/test') { const s = S.servers.find((x) => x.id === body.id); const ok = S.name !== 'unreachable' || s.kind === 'practice'; return { ok, latency_ms: ok ? s.latency_ms : null, says: ok ? `It answered in ${s.latency_ms} ms.` : 'No answer in 10 seconds. Check that it is running.' }; }
  if (k === 'POST servers/install') { if (!body.host) throw new Bad('Type the server address first.'); S.installed = body; return {}; }
  if (k === 'GET rules') return S.rules;
  if (k === 'POST rules') {
    if (!['program', 'site'].includes(body.kind) || !['tunnel', 'direct', 'block'].includes(body.action) || !body.match) throw new Bad('That rule is not complete.');
    const list = S.rules[body.kind + 's'], old = list.find((r) => r.match === body.match);
    if (old) { old.action = body.action; return old; }
    const r = { id: S.nextRule++, match: body.match, action: body.action, hits: 0 }; list.push(r); return r;
  }
  if (k === 'POST rules/remove') { for (const key of ['programs', 'sites']) S.rules[key] = S.rules[key].filter((r) => r.id !== body.id); return {}; }
  if (k === 'POST rules/trackers') { if ('on' in body) S.rules.trackers.on = !!body.on; if (body.update) S.rules.trackers.updated = now(); return S.rules.trackers; }
  if (method === 'POST' && route.startsWith('tools/')) {
    const name = route.slice(6);
    if (!['leaks', 'speed', 'devices', 'ports', 'dns', 'trace', 'ping', 'addresses'].includes(name)) throw new Bad('There is no such tool.');
    const id = S.nextJob++; S.jobs.set(id, { name, host: body.host || '', t: Date.now(), ms: name === 'speed' ? 1600 : 900 }); return { job: id };
  }
  const m = route.match(/^jobs\/(\d+)(\/stop)?$/);
  if (m) { const j = S.jobs.get(+m[1]); if (!j) throw new Bad('That job is gone.'); if (m[2]) j.stopped = true; return job(j); }
  if (k === 'GET events') return S.events.filter((e) => e.n > +(query.get('after') || 0));
  if (k === 'POST quit') return {};
  throw new Bad('There is no such thing to ask for.');
}

export function start(port = 0, scenario = 'on') {
  reset(scenario);
  const srv = http.createServer(async (req, res) => {
    const host = `127.0.0.1:${srv.address().port}`;
    const send = (status, type, body) => { res.writeHead(status, { ...HEADERS, 'Content-Type': type, 'Content-Length': Buffer.byteLength(body) }); res.end(body); };
    const json = (status, v) => send(status, 'application/json', JSON.stringify(v));
    const fail = (status, error) => json(status, { error });
    if (req.headers.host !== host) return fail(403, 'This is not the address of the knet window.');
    if (req.headers.origin && req.headers.origin !== 'http://' + host) return fail(403, 'Another web page may not talk to knet.');
    const url = new URL(req.url, 'http://' + host);
    if (url.pathname === '/mock/set') { reset(url.searchParams.get('scenario') || 'on'); return json(200, { scenario: S.name }); }
    if (url.pathname === '/mock/see') return json(200, { sent: S.sent, installed: S.installed, settings: settings(), rules: S.rules, status: S.status, open: S.conns.length, wanted: S.wanted, trial: !!S.trialEnd });
    let body = '';
    for await (const part of req) { body += part; if (body.length > 65536) return fail(413, 'That is too much at once.'); }
    if (url.pathname.startsWith('/api/')) {
      if (S.goneAfter !== null && url.pathname === '/api/state' && S.goneAfter-- <= 0) S.gone = true;
      if (S.gone) return req.socket.destroy();
      let data = {};
      try { data = body ? JSON.parse(body) : {}; } catch { return fail(400, 'That was not understood.'); }
      const route = url.pathname.slice(5);
      if (route === 'hello') return data.code === 'mock' ? json(200, { key: KEY }) : fail(403, "This window's one-time code is used or too old. Close it and open knet again.");
      if (req.headers['x-knet-key'] !== KEY) return fail(403, 'This window is not signed in. Close it and open knet again.');
      if (S.slow) await new Promise((r) => setTimeout(r, S.slow));
      try { return json(200, api(req.method, route, data, url.searchParams)); }
      catch (e) { if (!(e instanceof Bad)) console.error(e); return json(e instanceof Bad ? 400 : 500, { error: e instanceof Bad ? e.message : 'knet could not do that.', ...e.more }); }
    }
    if (url.searchParams.get('scenario')) reset(url.searchParams.get('scenario'));
    const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    if (!/^[\w-]+(\/[\w-]+)*\.\w+$/.test(name) || !TYPES[path.extname(name)]) return fail(404, 'There is no such page.');
    try { send(200, TYPES[path.extname(name)], await readFile(place(name))); }
    catch { fail(404, 'There is no such page.'); }
  });
  return new Promise((done) => srv.listen(port, '127.0.0.1', () => done(srv)));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  const srv = await start(+arg('port', 0), arg('scenario', 'on'));
  console.log(`http://127.0.0.1:${srv.address().port}/#c=mock`);
}
