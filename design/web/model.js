// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// What the numbers from knet mean, in words. No drawing here.
export const MODES = {
  apps: ['Chosen programs', 'Chosen programs', 'Only programs you point at knet. Everything else goes out from home.'],
  browsers: ['Browsers and most apps', 'Browsers and apps', 'Everything that follows the Windows setting. Some games, apps and video calls ignore it.'],
  everything: ['Everything on this PC', 'Everything', 'All traffic.'],
};
export const CHOICES = {
  site: ['A new one per site', 'Per site', 'Each site keeps its own address.'],
  connection: ['A new one per connection', 'Per connection', 'Every connection looks new. Some sites sign you out.'],
  timer: ['A new one on a timer', 'On a timer', 'One address for all sites, replaced on a timer.'],
  fixed: ['Stay the same', 'When I ask', 'One made-up address until you press New address.'],
  server: ["The server's own", 'Never', "Always the server's own address."],
};
// How often a free server makes room for another one in the same country.
export const MOVES = { 0: 'When I ask', 10: 'Every 10 minutes', 30: 'Every 30 minutes', 60: 'Every hour' };
export const PAUSES = [[5, 'For 5 minutes'], [15, 'For 15 minutes'], [60, 'For an hour']];
export const ACTIONS = { tunnel: 'Tunnel', direct: 'Direct', block: 'Block' };
export const viaWord = { tunnel: 'tunnel', direct: 'direct', blocked: 'blocked' };
export const nextWord = { tunnel: 'tunnel', direct: 'direct', block: 'blocked' };

const UNITS = [[1e15, ' PB'], [1e12, ' TB'], [1e9, ' GB'], [1e6, ' MB']];
export function bytes(n) {
  const [u, name] = UNITS.find((x) => n >= x[0]) || [];
  return u ? (n / u).toFixed(n < 100 * u ? 1 : 0) + name : n >= 1e3 ? Math.round(n / 1e3) + ' KB' : Math.round(n || 0) + ' B';
}
export const rate = (n) => bytes(n) + '/s';
export const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
export const left = (sec) => { sec = Math.max(0, Math.round(sec)); return Math.floor(sec / 60) + ':' + String(sec % 60).padStart(2, '0'); };
export const age = (sec) => { sec = Math.max(0, sec); return sec < 60 ? sec + ' s' : sec < 3600 ? Math.floor(sec / 60) + ' min' : Math.floor(sec / 3600) + ' h'; };
export const lasted = (sec) => (sec < 3600 ? `${Math.floor(sec / 60)} min` : sec < 86400 ? `${Math.floor(sec / 3600)} h ${Math.floor(sec / 60) % 60} min` : plural(Math.floor(sec / 86400), 'day'));
export const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
// How far a server is, as the time a question and its answer take.
export const secs = (ms) => (ms < 50 ? 'under 0.1' : String(Math.round(ms / 100) / 10));
export const away = (ms) => `${secs(ms)} second${ms >= 950 && ms < 1050 ? '' : 's'} away`;
// "today at 14:05", "yesterday", "26 December"
export function day(at, now) {
  const d = new Date(at * 1000), days = Math.round((new Date(now * 1000).setHours(0, 0, 0, 0) - new Date(at * 1000).setHours(0, 0, 0, 0)) / 864e5);
  return days < 1 ? `today at ${clock(at)}` : days < 2 ? 'yesterday' : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'long' });
}

export const practice = (D) => D.state.server?.kind === 'practice';
// A server of another VPN service, added from its file.
export const way = (D) => D.state.server?.kind === 'way';
export const ways = (D) => (D.servers || []).filter((v) => v.kind === 'way');
// The free servers are one entry in the list of servers, with a country of their own.
export const free = (D) => D.state.server?.kind === 'free';
// Where the name of the server says where you are.
export const place = (D) => free(D) || way(D);
// On, but an own server lets knet in and passes nothing on.
const mute = (D) => !free(D) && D.state.status === 'on' && !!D.state.why;
const LANDS = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' });
export function country(code) {
  const c = code.toUpperCase() === 'UK' ? 'GB' : code.toUpperCase();
  try { return LANDS.of(c)?.replace(' SAR China', '') || null; } catch { return null; }
}
const land = (D, code) => D.free?.countries.find((c) => c.code === code);
// knet's own names first: a browser has its own ideas about some of them.
export const landName = (D, code) => land(D, code)?.name || (D.state.server?.country === code && D.state.server.name) || country(code) || code;
// "the Netherlands", in the middle of a sentence.
export const the = (name) => (/^(Netherlands|United |Philippines|Maldives|Seychelles|Comoros|Bahamas|Gambia|Isle of |DR )|( Islands| Republic| Territory| Territories)$/.test(name) ? 'the ' : '') + name;
export const chosen = (D) => D.state.server?.chosen_country || '';
export const ofStrangers = (D, code) => land(D, code)?.by === 'volunteer';
// The chosen country has no server in the list any more: its name.
export const lacking = (D) => (free(D) && chosen(D) && D.free?.countries.length && !land(D, chosen(D)) ? landName(D, chosen(D)) : '');
export const FASTEST = 'Fastest free server';
// Which one that is: never one in the country the user is in already.
export const fastest = (D) => (D.free?.home_name ? `The quickest one outside ${the(D.free.home_name)}` : 'The one of Riseup that answers quickest');
// What another address costs, and whether the country stays.
export const moves = (D) => (chosen(D) ? 'another free server in the same country' : 'another free server, sometimes in another country');
export const choiceName = (D) => (!free(D) ? D.state.server?.name || 'None yet' : chosen(D) ? landName(D, chosen(D)) : FASTEST);
// Where you are now, or would be.
export const here = (D) => (free(D) && D.state.status === 'on' && D.state.server.country ? landName(D, D.state.server.country) : choiceName(D));
// Who runs the server in use, or the one that would be: "riseup", "university", "volunteer".
export const runs = (D) => (D.state.status === 'on' && D.state.server.by) || (ofStrangers(D, chosen(D)) ? 'volunteer' : 'riseup');
// On in another country than the chosen one, because none there answered: the chosen one's name.
export const elsewhere = (D) => (free(D) && D.state.status === 'on' && chosen(D) && D.state.server.country && D.state.server.country !== chosen(D) ? landName(D, chosen(D)) : '');
// "CH-FREE#4" in the file, "wg-CH-FREE-4.conf" or "ch-free-4.protonvpn.udp.ovpn" as its name: Switzerland.
export function wayName(file, text, taken) {
  const plain = file.replace(/\.(conf|ovpn)$/i, '');
  const marks = [...text.matchAll(/^\s*#\s*([A-Z]{2})(?:-[A-Z]+)*#\d+/gm), ...plain.matchAll(/(?<![A-Za-z])([A-Z]{2})(?![A-Za-z])/g), ...plain.matchAll(/(?:^|_)([a-z]{2})(?=\d|-free|-\d|-[a-z]{3}\.|_[a-z]{3}$)/g)];
  const base = marks.map((x) => country(x[1])).find(Boolean) || plain.trim().slice(0, 60) || 'VPN server';
  let name = base;
  for (let n = 2; taken.includes(name); n++) name = `${base} ${n}`;
  return name;
}
export const serverName = (D) => (practice(D) ? 'the practice server' : D.state.server?.name || 'your server');
// Never on yet: nothing went through, and the free servers never answered.
export const firstStart = (D) => D.state.status === 'off' && !D.state.wanted && !D.state.why && free(D) && !D.state.traffic.total && !!D.servers && !D.servers.find((v) => v.kind === 'free')?.last_ok;

// Where things stand, decided here once from what knet says. Every sentence, colour,
// button and the big switch follow from this word; nothing else looks at status.
export function phase(D) {
  if (D.gone) return 'gone';
  const st = D.state, p = st.protection;
  if (p.leftover) return 'leftover';
  if (st.pause) return 'break';
  // Asked for and not started yet counts as connecting.
  if (st.status === 'connecting' || (st.status === 'off' && st.wanted)) return p.helper === 'asking' ? 'asking' : p.holding ? 'switching' : 'connecting';
  if (st.status === 'problem') return p.holding ? 'down' : p.helper === 'refused' ? 'refused' : st.retrying ? 'trying' : 'failed';
  return st.status; // on, blocked, off
}
const WORD = { break: 'Paused', gone: 'Unknown', leftover: 'Blocked', asking: 'Waiting', switching: 'Switching', connecting: 'Connecting', blocked: 'Blocked', down: 'Tunnel down', refused: 'Off', trying: 'Trying', failed: 'Off', on: 'On', off: 'Off' };
export const switchWord = (D) => (phase(D) === 'failed' && D.state.wanted ? 'Not working' : WORD[phase(D)]);
// The switch is what was asked for. Its colour says how that is going.
export const wanted = (D) => D.ui.turning ?? (!!D.state.wanted && !D.state.pause);
// Without the one approval Windows asks each time everything is switched on.
export const asksEachTime = (D) => D.state.service === 'none' || D.state.service === 'old';
// What cannot be done without it: carrying the whole PC.
export const needsWindows = (D) => D.state.mode === 'everything';
export const inUse = (D, server) => wanted(D) && D.state.server?.id === server.id;
export function powerClass(D) {
  const p = phase(D);
  if (p === 'leftover') return 'held'; // red, but not switched on
  if (!wanted(D)) return '';
  return { on: 'on', connecting: 'wait', asking: 'wait', switching: 'wait', trying: 'seek', blocked: 'stop', down: 'alarm', failed: 'alarm' }[p] || (D.ui.turning ? 'wait' : '');
}

// The note about the protected part, wherever Windows is about to ask.
export const partNote = (D) => (D.state.service === 'ready' && D.state.protection.helper !== 'asking' ? null : {
  missing: 'Windows asks once; knet then puts its protected part in Program Files.',
  other: "knet's protected part is from another version. Windows asks before it is replaced. If you did not update knet, choose No.",
}[D.state.protection.part] || null);

export const COOKIES = 'Cookies and sign-ins still tell sites who you are.';
// When two sites do not get two addresses. null when each gets its own.
export function shared(D) {
  if (!generates(D)) return null;
  if (practice(D)) return 'Sites share the spare addresses on this PC, so two sites can get the same one.';
  return D.state.mode === 'everything' ? 'Sites behind the same network address may share one.' : null;
}
// What a way of changing addresses means, here and now.
export function choiceSays(D, k) {
  return k === 'site' ? `${shared(D) || CHOICES.site[2]} ${COOKIES}` : CHOICES[k][2];
}
// What a mode means, here and now. The part note is added by whoever shows it.
export function modeSays(D, mode) {
  if (mode !== 'everything') return MODES[mode][2];
  if (practice(D)) {
    const made = D.state.address.can_generate ? 'made-up IPv6 addresses' : 'made-up IPv6 addresses once you give it spare ones';
    return `Every program goes through knet: live list, rules, tracker blocking and ${made}. It does not hide your home address.`;
  }
  return 'All traffic of every program.' + (partNote(D) || D.state.service === 'ready' || D.state.protection.helper === 'on' ? '' : ' Windows asks for your approval.');
}

// What goes past the tunnel although it is up to knet, in every mode. knet itself is
// let through the kill switch, so this holds while blocked too.
export function around(D) {
  const n = D.rules?.programs.concat(D.rules.sites).filter((r) => r.action === 'direct').length;
  return [D.settings?.lan === 'direct' && 'your home network', D.rules ? n && `${plural(n, 'thing')} you send direct` : 'anything you send direct'].filter(Boolean);
}

const GOES = { apps: 'Only programs you set up go', browsers: 'Browsers and most apps go', everything: 'Everything on this PC goes' };
export function sentence(D) {
  const st = D.state, name = serverName(D), mode = st.mode, out = around(D), list = out.join(' and ');
  const held = st.protection.holding, but = out.length ? `, except ${list}.` : '.';
  switch (phase(D)) {
    case 'gone': return ['warn', 'knet is not answering', 'This page cannot tell whether you are protected.'];
    case 'leftover': return ['bad', 'Internet blocked', 'knet was ended while it was protecting this PC, so the internet is blocked.'];
    case 'break': return ['warn', 'Paused', `Back on by itself in ${left(st.pause.left)}. Until then sites see your home address.`];
    case 'asking': return ['warn', 'Waiting for Windows', 'Windows is asking for your approval. ' + (held ? 'What knet already holds stays held.' : 'You are not protected yet.')];
    // What knet is doing changes from second to second; what stays true stands under it.
    case 'switching': return ['', 'Switching', st.why || HELD];
    case 'connecting': return ['', 'Connecting', free(D) ? st.why || (chosen(D) ? `Looking for a free server in ${the(choiceName(D))}.` : 'Looking for the fastest free server.') : `Reaching ${name}. You are not protected yet.`];
    case 'blocked': {
      const who = st.protection.kill_switch ? 'The kill switch lets' : 'knet lets';
      return ['bad', 'Internet blocked', st.local ? `${who} nothing leave until knet can connect again.` : `${who} nothing leave until the tunnel is back` + but];
    }
    case 'down': return ['bad', 'Tunnel down', mode === 'browsers' ? 'Browsers cannot load pages. Other programs go direct.'
      : mode === 'apps' ? 'Programs that use knet cannot connect. Other programs go direct.' : 'What goes through knet cannot connect.'];
    case 'refused': return ['warn', 'Off', st.why || 'You did not approve the Windows question, so nothing changed.'];
    case 'trying': return ['warn', 'Not connected yet', st.why || 'The server does not answer yet.'];
    case 'failed': return ['warn', st.wanted ? 'Not working' : 'Off', st.why || 'The server did not answer. Check that it is running.'];
    case 'off':
      if (st.why) return ['warn', 'Off', st.why];
      if (free(D)) {
        const to = chosen(D) ? the(choiceName(D)) : 'another country';
        if (lacking(D)) return ['', 'Off', `There is no free server in ${to} right now. ${D.settings?.auto_next === false ? 'Choose another country.' : 'Turn on, and knet takes the fastest one.'}`];
        return ['', 'Off', firstStart(D) ? `Press the switch, and a few seconds later sites see ${to} instead of your home.` : `Sites see your home address. Turn on, and they see ${to} instead.`];
      }
      return ['', 'Off', 'Sites and your provider see your home connection.'];
    default:
      if (st.local) return ['warn', 'On, not hidden', 'Every program goes through knet. Sites still see your home connection.'];
      if (practice(D)) return ['warn', 'On for practice', 'This hides nothing from your provider.'];
      if (mute(D)) return ['warn', 'Nothing gets through', `${st.why} Choose another server, or wait: knet keeps looking.`];
      // A place says more than "protected". Green is for whom you have no reason to doubt.
      if (place(D)) return [runs(D) === 'riseup' ? 'good' : 'on', here(D), (elsewhere(D) ? `No server in ${the(elsewhere(D))} answered, so knet took ${the(here(D))}. ` : '') + `${GOES[mode]} out from there${mode === 'everything' ? but : '. Everything else goes straight from home.'}`];
      if (mode === 'everything') return ['good', 'Protected', `Everything goes through ${name}` + but];
      if (mode === 'browsers') return ['good', 'Browsers protected', `Browsers and most apps go through ${name}` + but];
      return ['good', 'Chosen programs protected', `Only programs you set up go through ${name}` + but];
  }
}
// The line under the name of a place: the city or whose computer it is, and how far away.
export function where(D) {
  const v = D.state.server, ms = D.state.latency_ms;
  if (phase(D) !== 'on' || !place(D) || mute(D)) return null;
  const at = { volunteer: "A volunteer's computer", university: 'A computer of the University of Tsukuba' }[v.by] || v.city;
  const line = [at, Number.isFinite(ms) ? away(ms) : ''].filter(Boolean).join(', ');
  return line && line[0].toUpperCase() + line.slice(1);
}
const HELD = 'Nothing that went through knet goes around it meanwhile.';
// What knet says beyond the sentence that already stands there.
const more = (why, said) => (why?.startsWith(said) ? why.slice(said.length).trim() : why);
// The second line under the sentence: knet's own reason, or the note before Windows asks.
export function detailSays(D) {
  const p = phase(D);
  if (p === 'asking') return partNote(D);
  // Both buttons of this screen bring up a Windows question.
  if (p === 'leftover') return D.state.protection.helper === 'asking' ? ['Windows is asking for your approval.', partNote(D)].filter(Boolean).join(' ') : more(D.state.why, sentence(D)[2]) || partNote(D);
  if (p === 'switching') return D.state.why ? HELD : null;
  if (p === 'trying') return /not on a network/.test(D.state.why) ? null : (/keeps trying/.test(D.state.why) ? '' : 'Still trying. ') + 'Until then this PC uses its normal connection.';
  return ['blocked', 'down'].includes(p) && D.state.why ? D.state.why : null;
}

// What goes around knet, for the amber line.
export function bypass(D) {
  const mode = D.state.mode, held = D.state.protection.holding, out = around(D), list = out.join(' and ');
  const cap = list && list[0].toUpperCase() + list.slice(1);
  const goes = `${cap} ${list === 'your home network' ? 'goes' : 'go'} straight from home`;
  switch (phase(D)) {
    case 'gone': return ['unknown', 'Not known right now'];
    case 'leftover': return ['none', 'Blocked by what the ended knet left behind'];
    case 'switching': return ['dim', 'knet is switching'];
    case 'blocked': return D.state.local ? ['none', 'knet holds everything until it can connect'] : out.length ? ['on', `Only ${list} can still leave`] : ['none', 'Nothing goes around: knet stops it'];
    case 'break': case 'off': case 'failed': case 'refused': case 'trying': case 'connecting': case 'asking':
      return held ? ['dim', 'What knet already holds stays held'] : ['on', 'Everything goes straight from home'];
  }
  const down = phase(D) === 'down';
  if (practice(D) && !down) return ['on', 'Everything still leaves from your home connection'];
  const also = out.length ? ', and what you set to direct,' : '';
  if (mode === 'apps') return ['on', `Other programs${also} go straight from home`];
  if (mode === 'browsers') return ['on', `Some games, apps and video calls${also} go straight from home`];
  if (out.length) return ['on', goes];
  if (down) return ['dim', 'What knet was carrying stays held'];
  return held ? ['none', 'Nothing goes around knet'] : ['dim', 'Not known right now'];
}

const HOME = (D) => D.state.seen.home6 || D.state.seen.home4;
export const homeIp = (D) => HOME(D)?.ip || null;
// All zeros is knet's way of saying it has not made one.
export const made = (ip) => (ip && ip !== '::' ? ip : null);
export const generates = (D) => D.state.address.can_generate && D.state.address.choice !== 'server';

const RUNS = { riseup: 'Riseup', university: 'University of Tsukuba', volunteer: 'A volunteer' };
// The four parties on the path and, in one line each, what they can see now.
export function parties(D) {
  const p = phase(D), mode = D.state.mode, pr = practice(D), on = p === 'on', out = around(D).length, it = place(D) ? 'a VPN' : 'your server', held = D.state.protection.holding;
  const by = (map, other) => map[p] ?? other;
  const unknown = { gone: 'Not known', switching: 'Not known while switching', leftover: 'Not known' };
  const provider = on ? (pr ? 'Sees the same as without knet' : mode !== 'everything' ? `Sees ${it}, and direct sites` : out ? `Sees ${it}, and direct sites` : `Sees ${it}, not the sites`)
    : by({ ...unknown, blocked: out && !D.state.local ? 'Sees only what goes direct' : 'Sees nothing new', down: 'Sees sites reached directly', asking: held ? 'Not known yet' : undefined }, 'Sees which sites you visit');
  const server = on ? (pr ? 'Runs on this PC' : free(D) && runs(D) !== 'riseup' ? 'Sees the sites, keeps records' : 'Sees which sites go through')
    : by({ ...unknown, blocked: 'Out of reach', down: 'Out of reach', failed: 'Out of reach', trying: 'Out of reach', connecting: 'Being reached', asking: 'Not reached yet' }, 'Not in use');
  const site = on ? (pr ? 'See an address from your home' : generates(D) ? 'See your made-up address' : free(D) ? `See ${the(here(D))}` : "See the server's address")
    : by({ ...unknown, leftover: 'See nothing from here', blocked: out && !D.state.local ? 'Direct traffic shows your home' : 'See nothing', down: 'Direct traffic shows your home', asking: held ? 'Not known yet' : undefined }, 'See your home address');
  return [
    ['laptop', 'This PC', 'Sees everything, as always'],
    ['provider', 'Your provider', provider],
    ['server', pr ? 'Practice server' : free(D) ? (lacking(D) && !on ? 'Free server' : RUNS[runs(D)]) : D.state.server?.name || 'Server', server],
    ['site', 'Sites', site],
  ];
}

// The three stretches between them.
export function links(D) {
  const p = phase(D), pr = practice(D);
  const sleeve = { on: 'enc', blocked: 'cut', down: 'cut', leftover: 'cut', connecting: 'wait', asking: 'wait', switching: 'wait', trying: 'wait' }[p] || 'idle';
  const words = { enc: pr ? 'Encrypted, inside this PC' : 'Encrypted', cut: 'Broken', wait: 'Not up yet', idle: 'Not in use' };
  return [[sleeve === 'cut' ? 'enc-off' : sleeve, words[sleeve]], [sleeve, words[sleeve]], [p === 'on' ? 'plain' : 'idle', p === 'on' ? 'Normal web' : 'Not in use']];
}

// What knet will do next time, from the same order as knet uses: program rules first,
// then the longest site rule.
export function ruleFor(D, program, host) {
  if (!D.rules) return null;
  const p = String(program || '').toLowerCase().replace(/\.exe$/, ''), site = String(host || '').toLowerCase();
  const own = p && D.rules.programs.find((r) => r.match.toLowerCase().replace(/\.exe$/, '') === p);
  if (own) return { ...own, kind: 'program' };
  const hit = D.rules.sites.filter((r) => site === r.match.toLowerCase() || site.endsWith('.' + r.match.toLowerCase()))
    .sort((a, b) => b.match.length - a.match.length)[0];
  return hit ? { ...hit, kind: 'site' } : null;
}
// The action a connection would get next time, only when it differs from what it has now.
export function changed(D, c) {
  const r = ruleFor(D, c.program, c.host);
  return r && nextWord[r.action] !== c.via ? r : null;
}

// An address as groups; the first `quiet` groups are the network and stay.
export function groups(ip, prefixLen) {
  if (!ip.includes(':')) return { all: ip.split('.'), quiet: 0 };
  const [a, b] = ip.split('::');
  const head = a ? a.split(':') : [], tail = b ? b.split(':') : [];
  const all = b === undefined ? head : [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail];
  return { all, quiet: Math.min(7, Math.max(1, Math.floor((prefixLen || 64) / 16))) };
}
export const tail = (ip) => (ip.includes(':') ? '\u2026:' + ip.split(':').slice(-2).join(':') : ip);
