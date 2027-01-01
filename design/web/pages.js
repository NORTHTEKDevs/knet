// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
import { h, icon } from './dom.js';
import * as M from './model.js';
import { btn, loading, sureBtn, sw, address, routeMark, usedAddress, programName, subject, connActions, nextNote, routeSays } from './parts.js';
import { proxySteps } from './home.js';
import { countries, finder } from './free.js';

const head = (title, lead, ...right) => h('div.head', { 'data-k': 'head' }, h('div', null, h('h1', null, title), h('p.lead', null, lead)), right);
const page = (name, ...kids) => h('div.page.' + name, { 'data-k': name.split('.')[0] }, ...kids);
const h2 = (text, k = text) => h('h2', { 'data-k': 'h:' + k }, text);
const item = (k, ...kids) => h('div.item', { 'data-k': k }, ...kids);
// Rows that belong together lie on one surface.
const group = (k, ...rows) => h('section.card.group', { 'data-k': 'g:' + k }, ...rows);
const txt = (title, ...small) => h('div.txt', null, h('b', null, title), small.filter(Boolean).map((x) => h('small', null, x)));
const table = (cols, rows) => h('table', { 'data-k': 'table' }, h('tr', null, cols.map((c) => h('th', null, c))), rows.map((r) => h('tr', null, r.map((c) => h('td', null, c)))));

/* ---------- connections ---------- */
export const FILTERS = {
  open: ['Open', (c) => c.state === 'open' || c.state === 'opening'],
  ended: ['Ended', (c) => c.state === 'ended' || c.state === 'failed'],
  blocked: ['Blocked', (c) => c.via === 'blocked'],
  all: ['All', () => true],
};
export function visible(D) {
  const q = D.ui.q.toLowerCase();
  const all = D.ui.filter === 'open' ? D.conns?.open || [] : [...(D.conns?.open || []), ...(D.conns?.recent || [])];
  const named = (c) => (programName(c) + ' ' + c.host).toLowerCase().includes(q);
  return all.filter((c) => FILTERS[D.ui.filter][1](c) && named(c)).sort((a, b) => b.since - a.since || b.id - a.id);
}
// Rows do not move about under the pointer or the keyboard: while either is on them
// the order is kept, a row that ends stays in its place, and new ones wait.
function shown(D) {
  const list = visible(D);
  const every = [...(D.conns?.open || []), ...(D.conns?.recent || [])];
  const held = (D.ui.hold || []).map((id) => every.find((c) => c.id === id)).filter(Boolean);
  return held.length ? [held, list.filter((c) => !D.ui.hold.includes(c.id)).length] : [list, 0];
}

function row(D, c) {
  const note = nextNote(D, c);
  const over = c.state === 'ended' || c.state === 'failed';
  return h('div.conn' + (over ? '.over' : '') + (note ? '.two' : ''), { 'data-k': 'c' + c.id, 'data-row': c.id, role: 'row', tabindex: '0', 'aria-label': `${programName(c)} to ${c.host}, ${M.viaWord[c.via]}` },
    h('button.cell.cut', { type: 'button', 'data-k': 'prog', 'data-act': 'subject', 'data-arg': 'program|' + c.program, title: programName(c), tabindex: '-1' }, programName(c)),
    h('button.cell.cut', { type: 'button', 'data-k': 'host', 'data-act': 'subject', 'data-arg': 'site|' + c.host, title: `${c.host}, port ${c.port}. ${routeSays(c)}`, tabindex: '-1' }, c.host),
    M.place(D) ? null : h('span.cut.addrcell', { 'data-k': 'addr' }, usedAddress(D, c)),
    routeMark(c.via),
    h('span.num.moved', { 'data-k': 'moved' }, h('span', null, c.via === 'blocked' ? '' : '\u2193 ' + M.bytes(c.down)), h('span', null, c.via === 'blocked' ? '0 B' : '\u2191 ' + M.bytes(c.up))),
    h('span.num.dim', { 'data-k': 'age', title: over ? 'How long it lasted' : 'How long it has been open' }, M.age((over ? c.ended : D.state.now) - c.since)),
    h('span.rowacts', { 'data-k': 'acts' }, connActions(D, c)),
    note);
}

function emptyConns(D) {
  const has = (D.conns?.open.length || 0) + (D.conns?.recent.length || 0);
  const box = (title, ...kids) => h('div.empty', { 'data-k': 'empty:' + title }, h('b', null, title), ...kids);
  if (!D.conns) return loading(D, 'conns');
  if (D.ui.q || (has && D.ui.filter !== 'open')) return box('Nothing matches', h('p', null, 'Try another word or filter.'));
  if (!M.wanted(D)) return box('knet is off', h('p', null, 'Connections appear here while knet is on.'), h('div.acts', null, btn('Turn knet on', 'toggle', '', '.pri')));
  if (D.state.mode === 'apps') return box('No connections yet', proxySteps(D));
  return box('No connections yet', h('p', null, 'Open a web page and it shows up here.'));
}

export function connections(D) {
  const [list, waiting] = shown(D);
  const sel = D.ui.sel && (D.ui.sel.type === 'program' || D.ui.sel.type === 'site') ? D.ui.sel : null;
  // One address for everything needs no column: the route says it.
  return page('conns' + (M.place(D) ? '.one' : ''),
    head('Connections', 'What is talking right now. This list is never saved.'),
    h('div.filters', { 'data-k': 'filters' },
      h('input', { type: 'search', 'data-k': 'q', 'data-in': 'q', value: D.ui.q, placeholder: 'Find a program or site ( / )', 'aria-label': 'Find a program or site' }),
      h('div.seg', { role: 'group', 'aria-label': 'Which to show' }, Object.entries(FILTERS).map(([k, [name]]) =>
        h('button', { type: 'button', 'data-act': 'filter', 'data-arg': k, 'data-k': 'f:' + k, 'aria-pressed': String(D.ui.filter === k) }, name))),
      sureBtn(D, 'Close all', 'Click again to close all', 'closeAll', '', '', { disabled: !D.conns?.open.length })),
    sel ? subject(D, sel.type, sel.name) : null,
    h('div.thead', { 'data-k': 'thead' }, ['Program', 'Site', M.place(D) ? null : 'Address it used', 'Route', 'Moved', 'Time', ''].map((t) => (t === null ? null : h('span' + (/Moved|Time/.test(t) ? '.num' : /^Address/.test(t) ? '.addrcell' : ''), null, t)))),
    h('div.rows', { 'data-k': 'rows', id: 'rows', role: 'table', 'aria-label': 'Connections' }, list.length ? list.map((c) => row(D, c)) : emptyConns(D)),
    h('p.hint', { 'data-k': 'hint' }, `${list.length} shown. ${waiting ? `${waiting} new, added when you move away. ` : ''}`, h('kbd', null, '\u2191'), h('kbd', null, '\u2193'), ' move ', h('kbd', null, 'X'), ' close ', h('kbd', null, 'D'), ' direct next time ', h('kbd', null, 'B'), ' block next time'));
}

/* ---------- addresses ---------- */
const COOKIES = `${M.COOKIES} Clear them, or use a private window, to look new.`;
const cmp = (k, label, value) => h('tr', { 'data-k': k }, h('th', { scope: 'row' }, label), h('td', null, value || h('span.dim', null, 'Not checked yet')));
const radios = (act, now, list) => h('div.card.group.radios', { 'data-k': 'choices', role: 'radiogroup', 'aria-label': 'When addresses change' }, list.map(([id, name, does, off]) =>
  h('button.choice', { type: 'button', role: 'radio', 'data-act': act, 'data-arg': id, 'data-k': 'ch:' + id, 'aria-checked': String(String(now) === id), disabled: off }, h('span.radio'), h('span', null, h('b', null, name), does ? h('small', null, does) : null))));

export function addresses(D) {
  const st = D.state, a = st.address, gen = M.generates(D), p = M.phase(D), on = p === 'on', can = a.can_generate, place = M.place(D), free = M.free(D);
  const { home4, home6, tunnel4, tunnel6 } = Object.fromEntries(Object.entries(st.seen).map(([k, v]) => [k, v?.ip]));
  // Nothing stands between sites and the home address.
  const bare = ['off', 'failed', 'refused', 'trying', 'connecting', 'asking'].includes(p) && !st.protection.holding;
  const list = D.addresses?.now, choice = can ? a.choice : 'server';
  const ip = M.made(gen ? a.current : place ? (on && tunnel4) || D.ui.was : tunnel6 || tunnel4);
  const live = on && !(place && !tunnel4), homes = (place ? [home4, home6] : [home6, home4]).filter(Boolean).join(' and ');
  const fresh = (off) => btn([icon('renew'), 'New address'], 'newAddress', '', '', { disabled: off, title: free ? `Goes to ${M.moves(D)}. (N)` : 'Shortcut: N' });
  return page('addresses',
    head('Addresses', place ? 'The address sites see. It belongs to the server, and you share it with others.' : !can ? 'This setup has one address until spare ones are added.'
      : M.practice(D) ? 'knet makes these addresses from your home network. There are as many as you gave this PC.' : 'knet makes these itself, as many as you like.',
    M.way(D) ? null : fresh(!on || !(gen || a.can_move))),
    h('section.card.addr', { 'data-k': 'card' },
      place ? h('p.sub', null, live || !ip ? 'Sites see' : 'Not in use right now. The last one sites saw was') : !live && ip ? h('p.sub', null, 'Not in use right now. This shows the last address knet made.') : null,
      ip ? address(ip, a.prefix_len, 'page', live ? '.hero6' : '.hero6.dim', !live) : place && bare && homes ? address(home4 || home6, 64, 'page', '.hero6.dim', true) : h('span.v6.plain', { 'data-k': 'noaddr' }, on || bare ? 'Not checked yet' : { switching: 'No address yet', gone: 'Not known' }[p] || 'No address right now'),
      place ? h('p.sub', { 'data-k': 'instead' }, bare && !ip ? 'Your home address. It tells them roughly where you are.' : `Without knet they would see ${homes || 'your home address (not checked yet)'}.`) : null,
      ip && gen ? h('p.sub', null, `Quiet half: the network of ${M.practice(D) ? 'your home' : 'your server'}. It stays. Bright half: made up by knet. This is what changes.`) : null),
    can || place ? null : h('p.note.warn', { 'data-k': 'cannot' }, M.practice(D) ? 'The practice server has no spare addresses. Give this PC some in Settings, and Windows will ask for your approval.' : 'This server has no spare addresses, so every site sees its own.'),
    place ? null : [h2('With and without knet', 'cmp'),
      group('cmp', h('table.cmp', { 'data-k': 'cmp' },
        cmp('c6', 'A site with IPv6 sees', on ? (gen ? M.made(a.current) : tunnel6) : bare ? home6 : null),
        cmp('c4', 'An older site (IPv4 only) sees', on ? (gen && D.settings?.only_generated ? 'nothing: knet refuses it, as you chose' : tunnel4) : bare ? home4 : null),
        cmp('cw', 'Without knet they would see', homes)))],
    h('p.sub', { 'data-k': 'limits' }, free ? `Free servers carry the older kind of address (IPv4). Nearly every site has it; the few that only have the newer one do not load. ${COOKIES}`
      : place ? COOKIES : `Some sites treat every address with the same quiet half as one visitor. ${M.COOKIES}`),
    M.way(D) ? null : h2('When addresses change', 'choices'),
    free ? [radios('move', D.settings?.move_minutes || 0, Object.entries(M.MOVES).map(([m, name]) => [m, name])),
      h('p.sub', { 'data-k': 'moves' }, `knet then goes to ${M.moves(D)}. Downloads and calls that are running stop.`)]
      : place ? null : radios('choice', choice, Object.entries(M.CHOICES).map(([k, [name, , does]]) => [k, name, k === 'site' ? M.shared(D) || does : does, !can && k !== 'server'])),
    choice === 'timer' ? item('mins', txt('Minutes between changes', 'Shorter means harder to follow and more sign-outs.'),
      h('input', { type: 'number', min: 1, max: 1440, value: a.minutes, 'data-change': 'minutes', 'data-k': 'minutes', 'aria-label': 'Minutes between changes' })) : null,
    !gen ? null : [
      group('show', item('show', txt('Show me my new addresses', 'Asks an outside web service five times and lists what it saw. That service learns those addresses.'), btn('Show me', 'runTool', 'addresses'))),
      h2('In use now', 'now'),
      !on ? h('p.note', { 'data-k': 'nonow' }, 'This list shows while knet is connected.')
        : !list ? loading(D, 'addresses')
          : !list.length ? h('p.note', { 'data-k': 'none' }, 'No site has asked for anything yet.')
            : table(['Site', 'Address it sees', 'Since', 'Connections'], list.map((x) => {
              const r = M.ruleFor(D, '', x.site);
              return [h('span', null, x.site, r && r.action !== 'tunnel' ? h('span.next', null, r.action === 'direct' ? 'Next time: direct, it sees your home address' : 'Next time: blocked') : null),
                h('span.ip', null, x.address), M.clock(x.since), String(x.connections)];
            }))]);
}

/* ---------- servers ---------- */
const out = (href, text) => h('a.btn', { href, target: '_blank', rel: 'noopener noreferrer' }, text);
// where knet lives: about_home() in src/about.kry
const HOME = 'https://github.com/NORTHTEKDevs/knet';
const field = (D, name, props) => h('input', { 'data-k': name, 'data-in': 'form', 'data-arg': name, value: D.ui.form[name] ?? '', autocomplete: 'off', spellcheck: 'false', ...props });

function serverRow(D, v) {
  const pr = v.kind === 'practice', wy = v.kind === 'way';
  return item('s:' + v.id, icon(pr ? 'laptop' : wy ? 'file' : 'server'),
    h('div.txt', null,
      D.ui.renaming === v.id ? h('form.form', { 'data-k': 'renform', 'data-submit': 'rename', 'data-arg': v.id },
        h('input', { type: 'text', 'data-k': 'rename', 'data-in': 'form', 'data-arg': 'rename', value: D.ui.form.rename, 'aria-label': 'New name' }), h('button.btn', { type: 'submit' }, 'Save'), btn('Cancel', 'renameCancel', '', '.flat'))
        : h('b', { title: v.name }, v.name),
      h('small', null, pr ? 'To try things out. Traffic still leaves from your home connection, so it hides nothing.'
        : wy ? `From a file, at ${v.host}. Many people share its address.` : `${v.host}, port ${v.port}. ${v.flags & 2 ? 'Can make new addresses.' : 'Has one address only.'}`),
      D.ui.tested[v.id] ? h('small.tested', { role: 'status' }, D.ui.tested[v.id]) : null),
    v.chosen ? h('span.st.good', { 'data-k': 'use' }, icon('check'), M.inUse(D, v) ? 'In use' : 'Chosen') : btn('Use', 'useServer', v.id),
    btn('Test', 'test', v.id, '.flat'),
    pr ? null : btn('Rename', 'renameStart', v.id, '.flat'),
    pr ? null : sureBtn(D, 'Remove', M.inUse(D, v) ? 'Click again to remove and turn knet off' : 'Click again to remove', 'removeServer', v.id));
}

// A file of another VPN service: choose or drop it, and a sign-in only when the file asks for one.
function addWay(D) {
  const { busy, login, wayError, form } = D.ui, open = D.ui.add === 'way';
  return h('div.adder', { 'data-k': 'addway' },
    item('way', icon('file'), txt('A file from another VPN service', 'WireGuard (.conf) or OpenVPN (.ovpn). Choose several at once, or drop them anywhere in this window.'),
      btn(open ? 'Close' : 'Where to get one', 'addServer', 'way', '.flat', { 'aria-expanded': String(open) }),
      h('label.btn.file', { 'data-k': 'pickfiles' }, busy === 'way' ? 'Adding' : 'Choose files', h('input', { type: 'file', multiple: true, accept: '.conf,.ovpn', disabled: busy === 'way', 'data-k': 'files', 'data-change': 'files', 'aria-label': 'Choose files' }))),
    wayError.length ? h('div.note.bad', { role: 'alert', 'data-k': 'wayerror' }, wayError.map((x) => h('p', null, x))) : null,
    login ? h('form.signin', { 'data-k': 'login', 'data-submit': 'login' },
      h('b', null, login.length === 1 ? `${login[0].name} needs the user name and password of its service` : `${login.length} files need the user name and password of their service`),
      h('p.sub', null, 'Often these are not the ones you sign in with. Many services show a separate pair for OpenVPN on your account page there.'),
      h('div.form', null, field(D, 'wuser', { type: 'text', placeholder: 'User name', 'aria-label': 'User name' }), field(D, 'wpass', { type: 'password', placeholder: 'Password', 'aria-label': 'Password' }),
        h('button.btn.pri', { type: 'submit', disabled: busy === 'login' }, busy === 'login' ? 'Adding' : 'Add'), btn('Cancel', 'loginCancel', '', '.flat')),
      D.ui.loginError ? h('p.note.bad', { role: 'alert' }, D.ui.loginError) : null) : null,
    open ? h('ol.steps', { 'data-k': 'waysteps' },
      h('li', null, h('b', null, 'Get a free account'), h('p', null, 'Proton VPN is free in several countries, without a data limit. One account is all you need.'), out('https://protonvpn.com/free-vpn', 'Open Proton VPN')),
      h('li', null, h('b', null, 'Download one file per country'), h('p', null, 'Sign in there and open Downloads, then WireGuard configuration. Choose Windows and a free server, press Create, then Download.'), out('https://account.protonvpn.com/downloads', 'Open the downloads page')),
      h('li', null, h('b', null, 'Give the files to knet'), h('p', null, 'A file holds a key to your account. knet keeps it protected by Windows; delete the download afterwards.'))) : null);
}
// A server the user rents: paste its code, or set it up from here.
function addRented(D) {
  const tab = D.ui.add, f = D.ui.form, busy = D.ui.busy === 'pair';
  const code = h('form', { 'data-k': 'pairform', 'data-submit': 'pair' },
    h('div.form', null, field(D, 'code', { type: 'text', class: 'wide', placeholder: 'knet1.', 'aria-label': 'Pairing code' }),
      field(D, 'name', { type: 'text', placeholder: 'Name (optional)', 'aria-label': 'Name for this server' }),
      h('button.btn.pri', { type: 'submit', disabled: busy }, busy ? 'Adding' : 'Add server')),
    h('p.sub', null, 'The code is a key to your server. Do not share it.'),
    D.ui.pairError ? h('p.note.bad', { role: 'alert' }, D.ui.pairError) : null);
  return h('div.adder', { 'data-k': 'addrented' },
    item('rented', icon('server'), txt('A server you rent', 'Yours alone, and knet can make new addresses on it. The company charges you for it.'),
      btn(tab === 'code' ? 'Close' : 'I have a code', 'addServer', 'code', '.flat', { 'aria-expanded': String(tab === 'code') }),
      btn(tab === 'install' ? 'Close' : 'Set one up', 'addServer', 'install', '', { 'aria-expanded': String(tab === 'install') })),
    tab === 'code' ? h('div.under', { 'data-k': 'withcode' }, h('p.sub', null, 'Paste the code your server printed when it was set up.'), code)
      : tab === 'install' ? h('ol.steps', { 'data-k': 'steps' },
        h('li', null, h('b', null, 'Rent a small Linux server'), h('p', null, 'Choose one that comes with IPv6, or knet cannot make new addresses on it.')),
        h('li', null, h('b', null, 'Tell knet where it is'), h('p', null, 'The company sends you these.'),
          h('div.form', null, field(D, 'host', { type: 'text', class: 'wide', placeholder: 'Server address', 'aria-label': 'Server address' }),
            field(D, 'user', { type: 'text', placeholder: 'User name', 'aria-label': 'User name' }),
            field(D, 'port', { type: 'number', min: 1, max: 65535, 'aria-label': 'Sign-in port' }))),
        h('li', null, h('b', null, 'Install'), h('p', null, 'A window opens and shows every command. You type your server password there; knet never sees it.'),
          btn('Open it and install', 'install', ''), D.ui.installNote ? h('p.sub', { role: 'status' }, D.ui.installNote) : null),
        h('li', null, h('b', null, 'Paste the code it prints'), h('p', null, 'It is the last line in that window.'), code)) : null);
}

export function servers(D) {
  const list = D.servers, busy = D.ui.busy === 'fastest';
  const own = list?.filter((v) => v.kind === 'way' || v.kind === 'rented') || [], practice = list?.filter((v) => v.kind === 'practice') || [];
  return page('servers',
    head('Servers', 'Where your traffic comes out, and so the country sites see.'),
    h('div.h2row', { 'data-k': 'freehead' }, h2('Free servers', 'free'), finder(D)),
    h('section.card.free', { 'data-k': 'free', 'aria-label': 'Free servers' }, countries(D)),
    h('div.h2row', { 'data-k': 'ownhead' }, h2('Your own', 'own'), M.ways(D).length > 1 ? btn(busy ? 'Asking each one' : 'Use the fastest file', 'fastest', '', '.flat', { disabled: busy }) : null),
    !list ? loading(D, 'servers') : group('servers', own.map((v) => serverRow(D, v)), addWay(D), addRented(D)),
    practice.length ? [h2('For practice', 'practice'), group('practice', practice.map((v) => serverRow(D, v)))] : null);
}

/* ---------- rules ---------- */
const seg = (kind, match, current) => h('div.seg', { role: 'group', 'aria-label': 'What happens to ' + match }, Object.entries(M.ACTIONS).map(([a, n]) =>
  h('button', { type: 'button', 'data-act': 'rule', 'data-arg': `${kind}|${a}|${match}`, 'data-k': 'a:' + a, 'aria-pressed': String(current === a) }, n)));

function ruleList(D, kind, title, example, entries, none) {
  return h('section', { 'data-k': kind, 'aria-label': title }, h2(title),
    h('form.form', { 'data-k': 'form', 'data-submit': 'addRule', 'data-arg': kind },
      h('input.wide', { type: 'text', 'data-k': 'new', 'data-in': 'form', 'data-arg': 'new' + kind, value: D.ui.form['new' + kind] ?? '', placeholder: example, 'aria-label': 'Add a ' + kind, autocomplete: 'off', spellcheck: 'false' }),
      h('select', { 'data-k': 'sel', 'data-in': 'form', 'data-arg': 'act' + kind, value: D.ui.form['act' + kind] || 'direct', 'aria-label': 'What to do with it' }, Object.entries(M.ACTIONS).map(([a, n]) => h('option', { value: a }, n))),
      h('button.btn', { type: 'submit' }, 'Add')),
    entries.length ? group('list', entries.map((r) => item('r:' + r.match,
      h('div.txt', null, h('b.cut', { title: r.match }, r.match), r.hits ? h('small', null, `Used ${M.plural(r.hits, 'time')}`) : null),
      seg(kind, r.match, r.action),
      r.id ? btn('Remove', 'removeRule', r.id, '.flat', { 'aria-label': 'Remove the rule for ' + r.match }) : h('span.blank'))))
      : h('p.note', { 'data-k': 'none' }, none));
}

export function rules(D) {
  const R = D.rules;
  if (!R) return page('rules', head('Rules', 'What goes through the tunnel, what goes direct and what is blocked.'), loading(D, 'rules'));
  const t = R.trackers;
  const named = new Set(R.programs.map((r) => r.match.toLowerCase()));
  const programs = [...R.programs, ...R.seen.filter((p) => !named.has(p.toLowerCase())).map((p) => ({ match: p, action: 'tunnel' }))];
  return page('rules',
    head('Rules', 'Tunnel sends it through the server in use. Direct skips the tunnel, so the site sees your home address. Block stops it loading.'),
    group('trackers', item('trackers', txt('Block known trackers', 'Stops sites on the tracker list from loading. Now and then a page breaks because of it.'), sw('Block known trackers', t.on, 'trackers', '')),
    item('tlist', txt('Tracker list', t.updated ? `Updated ${M.day(t.updated, D.state.now)}.` : 'Not updated yet.'), btn(D.ui.busy === 'trackers' ? 'Updating' : 'Update the list', 'trackersUpdate', '', '', { disabled: D.ui.busy === 'trackers' }))),
    h('div.two', { 'data-k': 'two' },
      h('div', { 'data-k': 'p' },
        ruleList(D, 'program', 'Programs knet has seen', 'Program name, like steam', programs, 'None yet. Programs appear here once they use knet.'),
        h('p.sub', null, D.state.mode === 'everything' ? 'A program rule wins over a site rule.' : 'Only programs that use knet appear, and rules only reach those. A program rule wins over a site rule.'),
        D.state.mode === 'apps' ? proxySteps(D) : null),
      h('div', { 'data-k': 's' },
        ruleList(D, 'site', 'Sites', 'Site, like example.com', R.sites, 'No site rules yet. Add one here, or from a row in Connections.'),
        h('p.sub', null, 'A site rule also covers its subdomains.'))));
}

/* ---------- tools ---------- */
export const TOOLS = {
  leaks: ['Leak check', 'Looks for your home address showing through.'],
  speed: ['Speed test', 'With and without the tunnel. Uses some data.'],
  addresses: ['My addresses', 'Asks a web service five times what it sees.'],
  devices: ['Devices on my Wi-Fi', 'Lists what answers on your home network.'],
  ports: ['Open doors on a machine (port check)', 'Sees which ones answer.', 'Machine, like example.com'],
  dns: ['Look up a name (DNS)', 'Turns a name into addresses.', 'Name, like example.com'],
  trace: ['Stops on the way (trace)', 'Shows the path to a site.', 'Site, like example.com'],
  ping: ['Time to reach a site (ping)', 'How fast it answers.', 'Site, like example.com'],
};
const st = (kind, text) => h('span.st.' + kind, null, icon(kind === 'good' ? 'check' : kind === 'bad' ? 'x' : 'warn'), text);

function speedSentence(r, off) {
  const a = r.through, b = r.without;
  if (!(b?.down_mbit > 0)) return 'The speed without the tunnel could not be measured. Run it again.';
  if (!a && !off) return 'Through the tunnel nothing could be measured. Check the server.';
  if (!a) return `Without the tunnel you get ${b.down_mbit} Mbit/s down. Turn knet on to compare.`;
  const kept = Math.round((a.down_mbit / b.down_mbit) * 100), extra = Math.round(a.ms - b.ms);
  return `Through the tunnel you get ${kept}% of your download speed, and sites take ${Math.abs(extra)} ms ${extra >= 0 ? 'longer' : 'less'} to answer.`;
}

function result(D, name, r) {
  if ([r.addresses, r.devices, r.ports, r.records, r.stops, r.times].some((x) => x && !x.length)) return h('p', { 'data-k': 'sum' }, 'Nothing answered.');
  if (name === 'leaks') return [h('p', { 'data-k': 'sum' }, st(r.ok ? 'good' : 'warn', r.says)),
    table(['Asked', 'Through knet', 'Without knet', 'Verdict'], r.rows.map((x) => [x.what, x.through ?? 'Not checked yet', x.without ?? 'Not checked yet', x.through === null || x.without === null ? st('warn', 'Not checked') : x.hidden ? st('good', 'Hidden') : st('warn', 'Shows')])),
    r.note && r.note !== r.says ? h('p.note.warn', { 'data-k': 'note' }, r.note) : null];
  if (name === 'speed') return [h('p', { 'data-k': 'sum' }, speedSentence(r, D.state.status === 'off')),
    table(['', 'Through the tunnel', 'Without it'], [['Download', 'down_mbit', ' Mbit/s'], ['Upload', 'up_mbit', ' Mbit/s'], ['Answer time', 'ms', ' ms']].map(([label, k, unit]) => [label, r.through ? r.through[k] + unit : D.state.status === 'off' ? 'Not checked yet' : 'Not measured', r.without ? r.without[k] + unit : 'Not checked yet']))];
  if (name === 'addresses') return [h('p', { 'data-k': 'sum' }, `The web service saw these ${r.addresses.length}:`), h('div', { 'data-k': 'five' }, r.addresses.map((ip, i) => address(ip, D.state.address.prefix_len, 'tool' + i, '.small')))];
  if (name === 'devices') return table(['Name', 'Address', 'Note'], r.devices.map((d) => [d.name || 'No name', d.address, d.note || '']));
  if (name === 'ports') return table(['Port', 'What usually uses it', 'State'], r.ports.map((p) => [String(p.port), p.use, st(p.open ? 'good' : 'warn', p.open ? 'Open' : 'Closed')]));
  if (name === 'dns') return table(['Kind', 'Answer'], r.records.map((x) => [x.kind, x.value]));
  if (name === 'trace') return table(['Stop', 'Address', 'Time'], r.stops.map((x) => [String(x.n), x.address || 'No answer', x.ms === null ? '' : x.ms + ' ms']));
  return table(['Try', 'Answered in'], r.times.map((t, i) => [String(i + 1), t === null ? 'No answer' : t + ' ms']));
}

export function tools(D) {
  const k = D.ui.tool, [name, does, needs] = TOOLS[k], job = D.jobs[k];
  const running = job?.state === 'running';
  return page('tools', head('Tools', 'Nothing runs until you press the button.'),
    h('div.toolgrid', { 'data-k': 'grid' },
      h('div', { 'data-k': 'list' }, Object.entries(TOOLS).map(([id, [n, d]]) =>
        h('button.tool', { type: 'button', 'data-act': 'tool', 'data-arg': id, 'data-k': 'tool:' + id, 'aria-current': String(id === k) }, h('b', null, n), h('small', null, D.jobs[id] ? { running: 'Running', done: 'Done', failed: 'Failed' }[D.jobs[id].state] + '. ' + d : d)))),
      h('section.card.out', { 'data-k': 'out:' + k, 'aria-label': name, 'aria-live': 'polite' }, h('h2', null, name), h('p.sub', null, does),
        h('form.form', { 'data-k': 'run', 'data-submit': 'runTool', 'data-arg': k },
          needs ? h('input.wide', { type: 'text', 'data-k': 'target', 'data-in': 'form', 'data-arg': 't' + k, value: D.ui.form['t' + k] ?? '', placeholder: needs, 'aria-label': needs, autocomplete: 'off', spellcheck: 'false' }) : null,
          running ? btn('Stop', 'stopTool', k, '', { 'data-k': 'stop' }) : h('button.btn.pri', { type: 'submit', 'data-k': 'go' }, job ? 'Run again' : 'Run')),
        !job ? h('p.note', { 'data-k': 'never' }, 'Not checked yet.') : null,
        running ? [h('progress', { 'data-k': 'bar', max: 1, value: job.progress, 'aria-label': name + ' running' }), h('p.sub', { 'data-k': 'says' }, job.says || 'Working.')] : null,
        job?.state === 'failed' ? h('p.note.bad', { 'data-k': 'failed', role: 'alert' }, job.says || 'It could not finish. Try again in a moment.') : null,
        job?.state === 'done' && job.says && job.says !== 'Done.' && job.says !== job.result?.says ? h('p.sub', { 'data-k': 'note-done' }, job.says) : null,
        job?.state === 'done' && job.result ? h('div.result', { 'data-k': 'result' }, result(D, k, job.result)) : null)));
}

/* ---------- events ---------- */
export function events(D) {
  const kinds = { good: ['good', 'Good'], info: [null, 'Note'], warning: ['warn', 'Warning'], bad: ['bad', 'Problem'] };
  return page('events', head('What happened', 'What knet did since it started. It never writes down which sites or programs you used.'),
    !D.events.length ? (D.err.events ? loading(D, 'events') : h('p.note', { 'data-k': 'none' }, 'Nothing yet.')) : group('events', [...D.events].reverse().map((e) => {
      const [c, w] = kinds[e.kind] || kinds.info;
      return item('e' + e.n, h('time.dim', null, M.clock(e.at)), c ? st(c, w) : h('span.st', null, icon('dot'), w), h('div.txt', null, e.text));
    })));
}

/* ---------- settings ---------- */
// key, name, one short line, kind, choices, and the rest of the story behind "More".
export const SETTINGS = [
  ['Starting', [
    ['start_with_windows', 'Start when you sign in', 'knet waits in the background.', 'sw'],
    ['connect_on_start', 'Turn on when it starts', 'The tunnel is up without a click.', 'sw', null, 'If the server is down, you see a warning at sign-in.'],
    ['auto_on', 'Turn on by itself on new networks', 'On any network you have not marked as trusted.', 'sw', null, 'For Wi-Fi in cafes, hotels and airports. It turns on the way you last used it. If Windows still has to approve, it asks.'],
    ['keep_running', 'Keep running when the window closes', 'The tunnel stays up.', 'sw', null, 'Switched off, closing the window stops knet.'],
    ['look_for_updates', 'Look for new versions', 'Asks GitHub once a day.', 'sw', null, "GitHub then sees an address of yours, or the server's while knet is on, and that it is knet. When a later version is there, What happened says so. knet never fetches or installs anything by itself."],
  ]],
  ['Free servers', [
    ['riseup', "Riseup's servers", 'The free servers of a small non-profit.', 'sw', null, 'knet takes one of them unless you choose something else. Riseup can see your home address and which sites you visit, and says it keeps no record of your address. It lives on donations: riseup.net/donate. Switched off, knet asks before it uses them again.'],
    ['volunteers', 'Servers of volunteers', 'More countries, on computers of strangers.', 'sw', null, 'They, and the project that lists them, can see your home address and which sites you visit, and keep records of both for weeks or months. What you type on https sites stays private. knet uses them only for a country you choose yourself, never for the fastest.'],
    ['move_minutes', 'Address changes', 'When knet goes to another free server.', 'sel', Object.entries(M.MOVES), 'It stays in the country you chose; with the fastest one the country can change. Downloads and calls that are running stop each time.'],
    ['auto_next', 'Use another country when one does not answer', 'knet takes the fastest one that does.', 'sw', null, 'Also for the files you added: knet goes on with the next one. Sites then see another country, and Home says so. Switched off, knet keeps trying the one you chose.'],
  ]],
  ['Protection', [
    ['kill_switch', 'Kill switch', 'If the tunnel drops, what uses it stops instead of going out from home.', 'sw', null, 'Only works when everything goes through knet. Nothing leaves then except your home network (unless you block it) and what you send direct; a program you send direct reaches only sites it has looked up before. Linux (WSL) and virtual machines on this PC are not covered: they can keep using your normal connection. Switched off, your normal connection returns after 10 seconds without the tunnel. It protects against a lost tunnel, not against a program on this PC that attacks knet.'],
    ['try_first', 'Try everything for a minute first', 'It goes back by itself unless you press Keep.', 'sw', null, 'For the first time everything goes through knet. knet switches this off after your first Keep.'],
    ['lan', 'Home network', 'Printers and other devices near you.', 'sel', [['direct', 'Reach directly'], ['block', 'Block']], 'Reaching them directly is convenient. With Block, knet carries nothing to them. To keep others on a shared Wi-Fi away from this PC, also send everything through knet and leave the kill switch on.'],
    ['dns', 'Who looks up site names', 'With a free server or a file, knet chooses this itself.', 'sel', [['server', 'The server in use'], ['1.1.1.1', 'Cloudflare (1.1.1.1)'], ['9.9.9.9', 'Quad9 (9.9.9.9)'], ['other', 'Another address']], 'Your choice counts when everything goes through a server you rent or the practice server; a public service then sees the names. Free servers and files use the name servers of that service. With servers of volunteers, Cloudflare and Quad9 are asked, encrypted so that the volunteer cannot read it.'],
    ['block_quic', 'Keep browsers on the older web connection', 'It runs better through the tunnel.', 'sw', null, 'The newer one, called QUIC, is blocked. Some video may start a little slower.'],
    ['check_address', 'Check what sites see', 'Asks an outside web service, which sees the address.', 'sw', null, 'After connecting, and now and then while this window is open.'],
  ]],
  ['Made-up addresses, with a server you rent', [
    ['only_generated', 'Only ever show made-up addresses', 'Some older sites will not load.', 'sw', null, 'Refuses sites that only know the older kind of address (IPv4).'],
    ['close_on_new', 'Close connections on a new address', 'Downloads and calls are cut off.', 'sw', null, 'The old address is dropped at once instead of when its connections end.'],
    ['laptop_addresses', 'Spare addresses on this PC', 'For the practice server. 0 means none.', 'num', [0, 64], 'Made from your home range, and shared by sites. Windows asks for approval.'],
  ]],
  ['Programs you set up yourself', [
    ['proxy_port', 'Port for programs', 'They connect to 127.0.0.1 on this number.', 'num', [1024, 65535], 'Change it only if something else uses it.'],
  ]],
];
// The short line, and more behind a word when there is more.
const told = (D, key, title, does, more, note) => {
  const open = !!D.ui.more[key];
  return h('div.txt', null, h('b', null, title),
    h('small', null, does, more ? [' ', h('button.more', { type: 'button', 'data-act': 'more', 'data-arg': key, 'data-k': 'more', 'aria-expanded': String(open), 'aria-label': (open ? 'Less about: ' : 'More about: ') + title }, open ? 'Less' : 'More')] : null),
    more && open ? h('small.story', { 'data-k': 'story' }, more) : null, note ? h('small', { 'data-k': 'note' }, note) : null);
};
function control(D, [key, title, does, type, opts, more]) {
  const v = typeof D.settings[key] === 'number' && type === 'sel' ? String(D.settings[key]) : D.settings[key];
  const ctl = type === 'sw' ? sw(title, v, 'flip', key)
    : type === 'num' ? h('input', { type: 'number', min: opts[0], max: opts[1], value: v, 'data-k': 'set', 'data-change': 'setting', 'data-arg': key, 'aria-label': title })
      : h('select', { value: v, 'data-k': 'set', 'data-change': 'setting', 'data-arg': key, 'aria-label': title }, opts.map(([id, name]) => h('option', { value: id }, name)));
  // Who looks up names can be any address.
  const listed = opts?.some((o) => o[0] === v);
  const other = key === 'dns' && (D.ui.otherDns || !listed);
  if (other) { ctl.value = 'other'; ctl.setAttribute('data-v', 'other'); }
  const note = key === 'laptop_addresses' ? M.partNote(D) : null;
  return item('set:' + key, told(D, key, title, does, more, note), other ? h('input', { type: 'text', 'data-k': 'dns', 'data-in': 'form', 'data-arg': 'dns', 'data-change': 'dns', value: D.ui.form.dns ?? (listed ? '' : v), placeholder: 'Like 9.9.9.9', 'aria-label': 'Address that looks up names' }) : null, ctl);
}
// Two things that are not settings of knet but of this PC: the approval, and this network.
function approval(D) {
  const how = D.state.service;
  if (!how) return null;
  const ready = how === 'ready';
  return item('approval', told(D, 'approval', 'Windows approval', ready ? 'Given. knet turns on without asking.' : how === 'old' ? 'Given to another version. Approve this one once.' : 'Windows asks each time everything is switched on.',
    'Approving once installs a small part of knet that Windows starts by itself. Only your Windows account can use it. A harmful program running under your account could then use it too, without a question. Removing it brings the question back.'),
  ready ? sureBtn(D, 'Remove', 'Click again to remove', 'unapprove', '') : btn('Approve once', 'approve', ''));
}
function thisNetwork(D) {
  const n = D.state.network;
  if (!n || n.kind === 'none') return null;
  return item('network', told(D, 'network', n.name || 'This network', n.known ? 'You trust the network you are on now.' : 'You have not marked this network as trusted.'),
    n.known ? btn('Stop trusting', 'known', 'no', '.flat') : btn('Trust it', 'known', 'yes'));
}
export function settings(D) {
  return page('settings', head('Settings', 'Changes are saved as you make them.'),
    !D.settings ? loading(D, 'settings') : SETTINGS.map(([title, rows], i) => [h2(title), group(title, rows.map((r) => control(D, r)), i ? null : [thisNetwork(D), approval(D)])]),
    group('quit', item('quit', txt('Quit knet', 'Stops the tunnel and puts your normal connection back.'), sureBtn(D, 'Quit', 'Click again to quit', 'quit', '', ''))),
    // what it is, under which licence, and where its source is
    h2('About'), group('about', item('about', txt('knet ' + (D.state?.version || ''), 'Free software under the GNU General Public License, version 3 or later. It comes without any warranty. The licences of its parts are in the file licences.txt next to the program.'), out(HOME, 'Source and help'))));
}
