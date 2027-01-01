// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
import { h, s, icon } from './dom.js';
import * as M from './model.js';
import { btn, loading, address, routeMark, programName, subject, connActions, nextNote, routeSays } from './parts.js';
import { chart } from './chart.js';
import { countries, finder, fits, quick } from './free.js';

function actions(D) {
  const other = M.free(D) ? 'Choose another country' : 'Test or change server';
  switch (M.phase(D)) {
    case 'gone': return [btn('Try again', 'retry', '', '.pri')];
    case 'leftover': return [btn('Turn on again', 'connect', '', '.pri'), btn('Restore my connection', 'restore', '')];
    case 'blocked': return [btn('Try again', 'connect', '', '.pri'), btn('Turn off', 'disconnect', '')];
    case 'down': return [btn('Try again', 'connect', '', '.pri'), btn('Turn knet off', 'disconnect', '')];
    case 'break': return [btn('Turn on now', 'connect', '', '.pri'), btn('Stay off', 'disconnect', '')];
    case 'connecting': case 'asking': return [btn('Cancel', 'disconnect', '')];
    case 'switching': return [btn('Turn knet off', 'disconnect', '')];
    case 'refused': return [btn('Ask again', 'connect', '', '.pri'), btn('Use browsers and most apps instead', 'connectBrowsers', '')];
    case 'trying': return [btn('Stop trying', 'disconnect', ''), btn(other, 'go', 'servers')];
    case 'failed': return [btn('Try again', 'connect', '', '.pri'), btn(other, 'go', 'servers'), M.wanted(D) ? btn('Turn knet off', 'disconnect', '') : null].filter(Boolean);
    case 'on': return M.elsewhere(D) ? [btn(`Try ${M.the(M.elsewhere(D))} again`, 'land', M.chosen(D))] : [];
    default: return [];
  }
}

export const isStale = (D) => M.phase(D) === 'gone';

// A button that shows what is chosen, and opens the choices with what each one means.
const picker = (D, name, face, menu, props = {}, cls = '') => h('div.picker', { 'data-k': 'p:' + name },
  h('button', { type: 'button', 'data-act': 'menu', 'data-arg': name, 'data-k': 'menu:' + name, 'aria-haspopup': cls ? 'dialog' : 'menu', 'aria-expanded': String(D.ui.menu === name), disabled: M.phase(D) === 'gone', ...props }, face, icon('chev')),
  D.ui.menu === name ? h('div.menu' + cls, { role: cls ? 'dialog' : 'menu', 'aria-label': cls ? 'Choose a country' : null, 'data-k': 'open:' + name }, menu()) : null);
const pick = (act, id, on, name, says, disabled) => h('button.choice', { type: 'button', role: 'menuitemradio', 'aria-checked': String(on), 'data-act': act, 'data-arg': id, 'data-k': act + ':' + id, disabled },
  h('span.radio'), h('span', null, h('b', null, name), says ? h('small', null, says) : null));

const SHIELD = { good: 'shieldOn', bad: 'shieldBad', warn: 'shieldWarn' };
function hero(D) {
  const [kind, word, rest] = M.sentence(D), more = M.detailSays(D), where = M.where(D), p = M.phase(D);
  const acts = actions(D), cls = M.powerClass(D), waits = ['connecting', 'switching', 'asking'].includes(p), since = p === 'on' && D.state.since >= 60 ? D.state.since : 0;
  const pause = p === 'on' && !D.state.trial ? picker(D, 'pause', [icon('pause'), 'Pause'], () => M.PAUSES.map(([min, name]) =>
    h('button.choice', { type: 'button', role: 'menuitem', 'data-act': 'pause', 'data-arg': min, 'data-k': 'pause:' + min }, h('b', null, name))), { class: 'btn', title: 'Use your normal connection for a while. knet comes back by itself.' }) : null;
  return h('header.hero' + (kind ? '.' + kind : ''), { 'data-k': 'hero' },
    h('span.mark', { 'data-k': 'mark' }, icon(p === 'break' ? 'shieldPause' : SHIELD[kind] || 'shield'),
      waits || p === 'trying' ? s('svg', { class: 'ring', viewBox: '0 0 64 64', 'aria-hidden': 'true' }, s('rect', { x: 1, y: 1, width: 62, height: 62, rx: 15, pathLength: 100 })) : null),
    h('div.words', { 'data-k': 'words' },
      h('div', { 'data-k': 'says', 'aria-live': 'polite', id: 'say' },
        h('h1.word', { 'data-k': 'word' }, word + ' ', since ? h('small.since', { title: 'Time connected' }, 'for ' + M.lasted(since)) : null),
        where ? h('p.where', { 'data-k': 'where' }, where) : null, h('p.say', { 'data-k': 'say' }, rest),
        more ? h('p.why' + (p === 'asking' && D.state.protection.part === 'other' ? '.warning' : ''), { 'data-k': 'why' }, more) : null),
      acts.length && !waits ? h('div.acts', { 'data-k': 'acts' }, acts) : null),
    h('div.heroend', { 'data-k': 'end' },
      // While knet is at work the way back stands beside the switch, so nothing on the page moves.
      waits ? h('div.acts', { 'data-k': 'acts' }, acts) : pause,
      h('button.big' + (cls ? '.' + cls : ''), { type: 'button', role: 'switch', 'aria-checked': String(M.wanted(D)), 'aria-label': 'knet: ' + M.switchWord(D), 'data-act': 'toggle', 'data-k': 'big', disabled: p === 'gone', title: 'Turn knet on or off (Ctrl+Enter)' },
        p === 'off' ? h('b.turn', { 'data-k': 'turn' }, 'Turn on') : null, h('span.sw', { 'data-k': 'sw' }))));
}

// At most one thing knet would like to know, and it can always be waved away.
function ask(D) {
  const st = D.state, p = M.phase(D), n = st.network, no = D.ui.later;
  const strip = (k, ic, title, says, ...acts) => h('section.ask.card', { 'data-k': 'ask:' + k }, icon(ic), h('div.txt', null, h('b', null, title), h('small', null, says)), h('div.acts', null, acts));
  if (st.trial || !['off', 'on', 'refused'].includes(p) || M.firstStart(D)) return null;
  if (M.needsWindows(D) && M.asksEachTime(D) && !no.service) return strip('service', 'shieldOn',
    st.service === 'old' ? 'Approve this version of knet once' : 'Skip the Windows question from now on',
    'Approve once, and knet turns on at once without asking.', btn('Not now', 'later', 'service', '.flat'), btn('Approve once', 'approve', '', '.pri'));
  if (n && !n.known && n.kind !== 'none' && D.settings && !no['net ' + n.name]) return strip('network', n.kind === 'wifi' ? 'wifi' : 'laptop',
    `${n.name || 'This network'} is new here`, D.settings.auto_on || p === 'on' ? 'Trust it only if it is yours.' : 'Turn knet on here, and by itself on every new network?',
    btn('Not now', 'later', 'net ' + n.name, '.flat'), btn('It is mine', 'known', 'yes'), p === 'on' ? null : btn('Turn on', 'guard', '', '.pri'));
  return null;
}

const sitesRule = (D) => {
  const a = D.state.address, newest = D.addresses?.now?.find((x) => x.address === a.current);
  const r = newest && M.ruleFor(D, '', newest.site);
  return r && r.action !== 'tunnel' ? { site: newest.site, r } : null;
};

// The address sites see: the second half of the card, on the same line as the words above it.
function seen(D) {
  const st = D.state, a = st.address, p = M.phase(D), free = M.free(D), home = M.place(D) ? st.seen.home4?.ip || M.homeIp(D) : M.homeIp(D);
  const card = (...kids) => h('div.addr', { 'data-k': 'addr', role: 'group', 'aria-label': 'The address sites see' }, ...kids);
  if (M.firstStart(D)) return card(h('p.free', null, 'Free, without an account, and there is nothing to set up.'),
    h('p.dim', null, 'It does not make you anonymous: cookies and sign-ins still tell sites who you are.'));

  const plain = (text, k) => h('span.v6.plain', { 'data-k': k }, text), notChecked = plain('Not checked yet', 'nc');
  const quiet = (ip, k = 'main') => address(ip, a.prefix_len, k, '.hero6.dim', true);
  const line = (label, note, shown, acts, ...more) => card(
    h('div.lab', { 'data-k': 'lab' }, h('span', null, label), note),
    h('div.line', { 'data-k': 'line' }, shown, acts.length ? h('div.acts', { 'data-k': 'acts' }, acts) : null), ...more);
  const check = btn('Check now', 'check', ''), asks = 'Checking asks an outside web service what it sees.';
  const copy = btn('Copy', 'copyAddress', '');
  // The home address is what sites see: what it is, and what it tells them.
  const atHome = (label, says, ...more) => line(label, null, home ? quiet(home, 'home') : notChecked, home ? [] : [check], h('p.sub', null, home ? says : `Your home address. ${asks}`), ...more);

  if (p !== 'on') {
    const held = st.protection.holding;
    // knet makes the addresses of some servers; of the others the page remembers what was seen.
    const made = M.generates(D) ? M.made(a.current) : D.ui.was;
    const last = made ? quiet(made) : plain({ switching: 'No address yet', gone: 'Not known' }[p] || 'No address right now', 'noaddr');
    if (p === 'blocked') return line(M.around(D).length ? 'Nothing that uses the tunnel reaches any site' : 'Sites see nothing from this PC right now', null, last, [],
      made ? h('p.sub', null, `The last address ${M.generates(D) ? 'knet made' : 'sites saw'} is shown greyed. It is not in use.`) : null);
    if (p === 'leftover') return line('Sites see nothing from this PC right now', null, last, [], h('p.sub', null, made ? 'The internet is blocked until you choose. The address shown is not in use.' : 'The internet is blocked until you choose.'));
    if (p === 'gone') return line(!made ? 'What sites see' : M.generates(D) ? 'The last address knet made' : 'The last address sites saw', null, last, [], h('p.sub', null, 'This page cannot say what sites see right now.'));
    if (p === 'switching' || (held && p !== 'down')) return line(made && free ? 'Until now sites saw' : 'What sites see', null, last, [], h('p.sub', null, 'knet is switching. This page cannot say yet which address sites will see.'));
    if (p === 'down') return atHome('Sites reached around knet see', 'Your home address. Nothing that should use the tunnel reaches any site.');
    return atHome('Sites see', ['connecting', 'asking'].includes(p) ? 'Your home address, until knet is connected.'
      : ['Your home address. It tells them roughly where you are.', !free && st.seen.home6 && st.seen.home4 ? [' Older sites (IPv4 only) see ', h('span.ip', null, st.seen.home4.ip), '.'] : '']);
  }

  const fresh = btn([icon('renew'), 'New address'], 'newAddress', '', '', { title: free ? `Goes to ${M.moves(D)}. Running downloads stop. (N)` : 'Shortcut: N' });
  // Where the web service that saw the address takes it to be.
  const at = st.seen.tunnel4?.country, other = at && free && at !== st.server.country, inLand = at ? M.the(M.landName(D, at)) : '';
  const instead = h('p.sub', { 'data-k': 'instead' }, `An address ${at && !other ? `in ${inLand} ` : ''}that others use too, instead of your home address`, home ? [' ', h('span.ip', null, home)] : ' (not checked yet)', '.', other ? ` Some sites take it for one in ${inLand}.` : '');
  if (M.place(D)) {
    const ip = st.seen.tunnel4?.ip || st.seen.tunnel6?.ip;
    const looking = !ip && D.settings?.check_address !== false && st.since < 20;
    return line(ip || !D.ui.was || !looking ? 'Sites see' : 'Until now sites saw', a.next_at ? h('span.dim', null, `New one in ${M.left(a.next_at - st.now)}`) : null,
      ip ? address(ip, 0, 'main', '.hero6') : D.ui.was && looking ? quiet(D.ui.was) : notChecked, [ip || looking ? null : check, a.can_move ? fresh : null, ip ? copy : null].filter(Boolean),
      ip ? instead : h('p.sub', { 'data-k': 'look' }, looking ? 'knet is asking a web service what it sees.' : asks));
  }

  const gen = M.generates(D), pr = M.practice(D);
  const server = st.seen.tunnel6?.ip || st.seen.tunnel4?.ip;
  const v4 = st.seen.tunnel4?.ip;
  const ruled = gen && a.choice === 'site' && sitesRule(D);
  const refused = gen && D.settings?.only_generated ? 'Older sites (IPv4 only) are refused, as you chose.' : null;
  const label = !gen ? (a.choice === 'server' ? "Sites see the server's own address" : 'This setup uses one address')
    : a.choice === 'site' ? (ruled ? `${ruled.site} was given this. Next time: ${M.nextWord[ruled.r.action]}` : 'The newest address a site was given')
      : a.choice === 'connection' ? 'The address of the newest connection' : 'Sites see';
  const note = !gen ? null
    : a.choice === 'site' ? btn('See all addresses', 'go', 'addresses', '.flat.inline', { title: 'See which site has which address' })
      : a.choice === 'timer' ? h('span.dim', null, a.next_at ? `New one in ${M.left(a.next_at - st.now)}` : '')
        : a.choice === 'connection' ? btn('See addresses made', 'go', 'addresses', '.flat.inline') : h('span.dim', null, 'Stays until you ask');
  const shown = gen ? (a.current ? address(a.current, a.prefix_len, 'main', '.hero6') : plain('No site has asked yet', 'none'))
    : server ? address(server, a.prefix_len, 'main', '.hero6', false) : notChecked;
  return line(label, note, shown, [gen ? fresh : null, (gen ? a.current : server) ? copy : null].filter(Boolean),
    h('p.sub', { 'data-k': 'more' }, 'Without knet they would see ', home ? h('span.ip', null, home) : 'your home address (not checked yet)', '. ',
      st.local ? ['Sites still see your home connection.', gen ? ' Newer sites (IPv6) see a made-up address of it.' : '', refused ? ' ' + refused : '']
        : refused || (pr ? (gen ? 'Only the second half is new here. The first half still points to your home.' : 'Nothing is made up here: the practice server sends from your own home address.')
          : `An older site (IPv4 only) sees ${v4 ? v4 + ', ' : ''}the server's one address.`)));
}

function tiles(D) {
  const st = D.state, choice = st.address.choice, can = st.address.can_generate, now = can ? choice : 'server', min = st.address.minutes, move = D.settings?.move_minutes || 0;
  const face = (ic, label, value, full = value) => [icon(ic), h('span.face', null, h('small', null, label), h('b', { title: full }, value))];
  const part = M.partNote(D), place = M.place(D);
  // The practice server is a choice for the servers page, unless it is the one in use.
  const own = (D.servers || []).filter((v) => v.kind !== 'free' && (v.kind !== 'practice' || v.chosen) && fits(D, v.name));
  const kinds = { practice: 'For practice', way: 'Your file', rented: 'Rented' };
  const says = `knet goes to ${M.moves(D)}. Downloads and calls that are running then stop.`;
  return h('section.tiles' + (M.way(D) ? '.two' : ''), { 'data-k': 'tiles', 'aria-label': 'Choices' },
    picker(D, 'server', face(M.practice(D) ? 'laptop' : place ? 'globe' : 'server', place ? 'Country' : 'Server', M.choiceName(D)), () => [
      finder(D),
      h('div.scroll', { 'data-k': 'scroll' }, countries(D, true),
        own.length ? h('section.from', { 'data-k': 'from:own' }, h('p', null, h('b', null, 'Your own')), h('div.lands', null, own.map((v) =>
          h('button.land', { type: 'button', 'data-act': 'useServer', 'data-arg': v.id, 'data-k': 'useServer:' + v.id, 'aria-pressed': String(!!v.chosen) }, icon('check'), h('span.cut', { title: v.name }, v.name), h('small', null, kinds[v.kind]))))) : null),
      h('div.menufoot', { 'data-k': 'foot' }, btn('Add a file or a server', 'go', 'servers', '.flat'))], { title: 'Choose a country (C)' }, '.choose'),
    picker(D, 'mode', face('apps', 'What goes through', M.MODES[st.mode][1], M.MODES[st.mode][0]), () => [
      Object.entries(M.MODES).map(([k, v]) => pick('mode', k, st.mode === k, v[0], M.modeSays(D, k) + (k === 'everything' && part ? ' ' + part : ''))),
      h('div.menufoot', { 'data-k': 'foot' }, btn('Set up a single program', 'how', '', '.flat'))]),
    M.way(D) ? null : M.free(D) ? picker(D, 'move', face('renew', 'Address changes', M.MOVES[move] || `Every ${move} minutes`), () => [
      h('p.menusay', { 'data-k': 'why' }, says), Object.entries(M.MOVES).map(([m, name]) => pick('move', m, +m === move, name))])
      : picker(D, 'choice', face('renew', 'Address changes', now === 'timer' ? `Every ${min} min` : M.CHOICES[now][1]), () => [
        can ? null : h('p.menusay', { 'data-k': 'why' }, 'This setup has one address only. ', M.practice(D) ? btn('Give this PC spare addresses', 'go', 'settings', '.flat.inline') : 'The server has no spare addresses.'),
        Object.entries(M.CHOICES).map(([k, v]) => pick('choice', k, now === k, v[1], M.choiceSays(D, k), !can && k !== 'server')),
        now === 'timer' ? h('label.menufoot.mins', { 'data-k': 'foot' }, 'Every ', h('input', { type: 'number', min: 1, max: 1440, value: min, 'data-change': 'minutes', 'data-k': 'minutes', 'aria-label': 'Minutes between changes' }), ' minutes') : null]));
}

// Four columns of one width: who it is, and under it what they can see now.
function route(D, told) {
  const parties = M.parties(D), links = M.links(D), [kind, text] = M.bypass(D);
  const sel = D.ui.sel;
  const picked = sel && sel.type === 'conn' ? D.conns?.open.concat(D.conns.recent).find((c) => c.id === sel.id) : null;
  const via = picked?.via;
  const row = parties.map(([id, name, sees], i) => {
    const [cls, word] = links[i] || [];
    const lit = via && via !== 'tunnel' ? 'idle' : cls;
    return h('button.station', { type: 'button', 'data-k': 'st:' + id, 'data-act': 'station', 'data-arg': id, 'aria-expanded': String(sel?.type === 'station' && sel.id === id) },
      h('span.rail', null, icon({ laptop: 'laptop', provider: 'wifi', server: 'server', site: 'globe' }[id]),
        cls ? h('span.link.' + lit, null, h('i'), lit === 'cut' || lit === 'enc-off' ? icon('x') : lit === 'enc' ? h('em', null, word) : null) : null),
      h('b', null, name), h('small', null, sees));
  });
  const picktext = via === 'direct' ? `${programName(picked)} to ${picked.host} goes straight from home` : via === 'blocked' ? `${programName(picked)} to ${picked.host} is stopped here` : null;
  const amber = via ? (via === 'direct' ? 'on' : via === 'blocked' ? 'none' : 'dim') : kind;
  return h('section.route.card', { 'data-k': 'route', 'aria-label': 'The path your traffic takes' },
    h('div.stations', { 'data-k': 'stations' }, row),
    h('p.legend', { 'data-k': 'legend' },
      h('span.around.' + amber, null, h('i'), picktext || (via === 'tunnel' ? `${programName(picked)} to ${picked.host} goes through the tunnel` : text)),
      told ? null : btn('Who can see what', 'station', sel?.type === 'station' ? sel.id : 'provider', '.flat.inline', { 'data-k': 'who' })));
}

// The longer version of the four columns, for the state things are in now.
const WHO = (D) => {
  const p = M.phase(D), pr = M.practice(D), on = p === 'on', out = D.state.local ? 0 : M.around(D).length;
  const keeps = !M.free(D) ? ' You trust the service with that.' : { riseup: ' Riseup says it keeps no record of your address.', university: ' VPN Gate keeps your home address for three months or more, and where you went for two weeks or more.', volunteer: ' It is the computer of a stranger. Your home address is kept for three months or more, and where you went for two weeks or more.' }[M.runs(D)];
  const [provider, server, site] = ['gone', 'switching', 'leftover'].includes(p) || (p === 'asking' && D.state.protection.holding) ? Array(3).fill('Not known right now.')
    : p === 'blocked' ? [out ? 'Only what goes direct.' : 'Nothing while blocked.', 'Nothing while blocked.', out ? 'Only what goes direct, and it shows your home address.' : 'Nothing while blocked.']
      : p === 'down' ? ['Which sites you reach directly, when and how much.', 'Nothing: it is out of reach.', 'For anything that goes direct, your home address.']
        : !on ? ['Which sites you visit, when and how much.', 'Nothing: knet is not using it.', 'Your home address, and what you send them.']
          : pr ? ['Which sites you visit, when and how much.', 'The practice server runs on this PC.', 'Your home address, what you send, and cookies you carry.']
            : M.place(D) ? ['That you use a VPN, when and how much. Not the sites behind it.' + (out || D.state.mode !== 'everything' ? ' It also sees what goes direct.' : ''),
              'Your home address and which sites you visit, not what is inside https pages.' + keeps,
              `An address ${M.free(D) ? `in ${M.the(M.here(D))} ` : ''}that others use too. Cookies and sign-ins still give you away.`]
            : ['That you talk to your server, when and how much. Not the sites behind it.' + (out ? ' It also sees what goes direct.' : ''),
              'Which sites go through it, not what is inside https pages. Whoever rents it to you could see the same.',
              "The server's network instead of your home. Cookies and sign-ins still give you away."];
  return [
    ['provider', 'Your internet provider', provider],
    ['server', M.place(D) ? M.free(D) ? M.parties(D)[2][1] : 'The VPN service' : 'Your server', server],
    ['site', 'Sites', site],
    ['laptop', 'Around knet', 'What goes direct is seen by your provider and the site as always.'],
  ];
};
const whoTable = (D, id) => h('table', null, h('caption', null, 'Who can see what'), WHO(D).map(([k, name, text]) =>
  h('tr' + (k === id ? '.hl' : ''), { 'data-k': k }, h('th', { scope: 'row' }, name), h('td', null, text))));
function station(D, id) {
  const act = {
    laptop: btn('Settings', 'go', 'settings'), provider: btn('Run a leak check', 'runTool', 'leaks'),
    server: btn(M.free(D) ? 'Change country' : M.way(D) ? 'Test or change country' : 'Test or change server', 'go', 'servers'), site: btn('See addresses', 'go', 'addresses'),
  }[id];
  return h('div.detail.who', { 'data-k': 'who', role: 'region', 'aria-label': 'Who can see what' },
    whoTable(D, id),
    h('div.whoacts', null, act, btn('Done', 'sel', '', '.flat')));
}

export function proxySteps(D) {
  const port = D.state.proxy.port;
  return h('div.steps', { 'data-k': 'steps' },
    h('p', null, h('b', null, 'Point a program at knet. '), 'In the program, look for Settings, then Network or Connection, then Proxy. If it asks for a kind, choose SOCKS5 or HTTP. Then paste this. Only programs set up this way use knet.'),
    h('div.acts', null, btn(`Copy 127.0.0.1:${port}`, 'copy', `127.0.0.1:${port}`, '.pri'), btn('Or use browsers and most apps', 'mode', 'browsers')));
}

function detail(D) {
  const sel = D.ui.sel;
  if (sel.type === 'station') return station(D, sel.id);
  if (sel.type === 'how') return h('div.detail', { 'data-k': 'howto' }, proxySteps(D), btn('Done', 'sel', '', '.flat'));
  if (sel.type === 'conn') {
    const c = D.conns?.open.concat(D.conns.recent).find((x) => x.id === sel.id);
    if (!c) return h('div.detail', { 'data-k': 'gone' }, h('span.dim', null, 'That connection is no longer listed.'), btn('Done', 'sel', '', '.flat'));
    return h('div.detail', { 'data-k': 'conn:' + c.id, role: 'region', 'aria-label': c.host },
      h('div.what', null,
        h('b', { title: c.host }, `${programName(c)} to ${c.host}`),
        h('span.dim', null, c.state === 'ended' || c.state === 'failed' ? 'It has ended. ' : '', routeSays(c)),
        nextNote(D, c)),
      h('div.rowacts', null, connActions(D, c)),
      h('div.acts', null, btn('All of this program', 'subject', 'program|' + c.program), btn('This site', 'subject', 'site|' + c.host), btn('Done', 'sel', '', '.flat')));
  }
  return subject(D, sel.type, sel.name);
}

function live(D) {
  const open = D.conns?.open || [];
  let top = [...open].sort((a, b) => (b.down + b.up) - (a.down + a.up) || a.id - b.id).slice(0, D.ui.liveRows || 4);
  // Rows do not move about under the pointer or the keyboard.
  if (D.ui.hold) { const held = D.ui.hold.map((id) => open.find((c) => c.id === id)).filter(Boolean); if (held.length) top = held; }
  const old = isStale(D);
  return h('section.card.panel.live' + (old ? '.old' : ''), { 'data-k': 'live', 'aria-label': 'Busiest connections' },
    h('div.phead', null, h('h2', null, old ? 'Last seen connected' : 'Connected now'), btn(open.length ? `All ${open.length} connections` : 'Connections', 'go', 'connections', '.flat.small')),
    !D.conns ? loading(D, 'conns')
      : !top.length ? h('p.none', { 'data-k': 'empty' }, !M.wanted(D) ? 'Connections appear here while knet is on.' : M.phase(D) !== 'on' ? 'Nothing is connected through knet right now.' : D.state.mode === 'apps' ? 'No connections yet. Only programs set to use knet appear here.' : 'No connections yet. Open a web page and it shows up here.')
        : h('div.lrows', { 'data-k': 'lrows' }, top.map((c) =>
          h('button.lrow', { type: 'button', 'data-k': 'lv:' + c.id, 'data-act': 'pickConn', 'data-arg': c.id, 'data-row': c.id, 'aria-expanded': String(D.ui.sel?.type === 'conn' && D.ui.sel.id === c.id) },
            h('span.cut', { title: programName(c) }, programName(c)), h('span.cut.dim', { title: c.host }, c.host),
            h('span.num', null, old || D.rates[c.id] === undefined ? M.bytes(c.down + c.up) : M.rate(D.rates[c.id])), routeMark(c.via)))));
}

// Nothing is connected and nothing moved lately: no two empty boxes. With the free servers
// the countries stand here then, also right after turning off.
const nothing = (D) => {
  const p = M.phase(D);
  if (p === 'on' || isStale(D) || D.conns?.open.length) return false;
  if (M.free(D) && ['off', 'trying', 'failed', 'refused'].includes(p)) return true;
  return !!D.history && !D.history.down.some(Boolean) && !D.history.up.some(Boolean);
};
const soon = (D) => (M.free(D) ? quick(D) : h('p.soon.card', { 'data-k': 'soon' }, icon('list'), 'What is connected, and how much goes through knet, shows here while it is on.'));

// A large window with nothing going on yet has room to say it without being asked.
const told = (D) => h('section.card.panel.who.all', { 'data-k': 'whoall', 'aria-label': 'Who can see what' }, h('div.phead', null, h('h2', null, 'Who can see what')), whoTable(D, D.ui.sel?.id));

export function home(D) {
  const wide = D.ui.wide, none = nothing(D), tells = wide && none, sel = tells && D.ui.sel?.type === 'station' ? null : D.ui.sel;
  const top = [h('section.now.card', { 'data-k': 'now' }, hero(D), seen(D)), ask(D), tiles(D), route(D, tells)];
  const cls = (wide ? '.wide' : '') + (D.state.trial ? '.ontrial' : '');
  const lower = (...kids) => h('div.lower' + (sel || (none && !(wide && M.free(D))) ? '.picked' : ''), { 'data-k': 'lower' }, sel ? detail(D) : null, ...kids);
  // The cards keep their places whether knet is on or off: only what is beside or under them changes.
  if (wide) return h('div.home' + cls, { 'data-k': 'home' }, h('div.col', { 'data-k': 'col' }, top, none ? told(D) : chart(D, isStale(D))), lower(none ? sel ? null : soon(D) : live(D)));
  return h('div.home' + cls, { 'data-k': 'home' }, h('div.col', { 'data-k': 'col' }, top), lower(...(sel ? [] : none ? [soon(D)] : [chart(D, isStale(D)), live(D)])));
}
