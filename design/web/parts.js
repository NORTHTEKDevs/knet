// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Pieces used on more than one page.
import { h } from './dom.js';
import * as M from './model.js';

// Every control names its action; app.js listens once for all of them.
export const btn = (label, act, arg, cls = '', props = {}) =>
  h('button' + (cls.startsWith('.') ? '.btn' + cls : '.btn'), { type: 'button', 'data-act': act, 'data-arg': arg, 'data-k': `${act}:${arg ?? ''}`, ...props }, label);

export const sureBtn = (D, label, sure, act, arg, cls = '.flat', props = {}) => {
  const id = `${act}:${arg ?? ''}`;
  return D.ui.sure === id ? btn(sure, act, arg, '.danger', props) : btn(label, 'sure', id, cls, { ...props, 'data-k': id });
};

export const sw = (label, on, act, arg, props = {}) =>
  h('button.sw', { type: 'button', role: 'switch', 'aria-checked': String(!!on), 'aria-label': label, 'data-act': act, 'data-arg': arg, 'data-k': `${act}:${arg ?? ''}`, ...props });

// A list that has not arrived: still asking, or why it did not come.
export const loading = (D, name) => (D.err[name]
  ? h('div.note.bad', { 'data-k': 'load', role: 'alert' }, h('p', null, D.err[name]), btn('Try again', 'retry', name))
  : h('p.note', { 'data-k': 'load' }, 'Loading'));

// An IPv6 address: the network half quiet, the made-up half bright. An IPv4 address is all
// the server's, so all of it is bright. Only characters that changed are new nodes, so only
// they roll (see dom.js).
export function address(ip, prefixLen, key, cls = '', quietAll = false) {
  const { all, quiet } = M.groups(ip, prefixLen), four = !ip.includes(':');
  return h('span.v6' + (four ? '.v4' : '') + cls, { 'data-k': key, role: 'img', 'aria-label': ip }, all.map((word, n) => {
    const own = !quietAll && n >= quiet;
    return h('b' + (own ? '.own' : ''), { 'data-k': 'g' + n, 'aria-hidden': 'true' },
      [...word].map((ch, i) => h(ch === 'f' ? 'i.thin' : 'i', { 'data-k': i + ch, 'data-roll': own }, ch)),
      n < all.length - 1 ? h('i.colon', { 'data-k': ':' }, four ? '.' : ':') : null);
  }));
}

export const routeMark = (via) => h('span.via.' + via, null, h('i', { 'aria-hidden': 'true' }), { tunnel: 'Tunnel', direct: 'Direct', blocked: 'Blocked' }[via]);

export const usedAddress = (D, c) => (c.via === 'direct' ? h('span.dim', { title: 'Your home address' }, 'your home')
  : c.via === 'blocked' ? h('span.dim', null, 'none')
  : !c.address ? h('span.dim', null, D.state.seen.tunnel4?.ip || "the server's")
  : h('span.ip', { title: c.address }, M.tail(c.address)));

export const programName = (c) => c.program || 'Unknown program';

// "This connection: tunnel. Next time: direct."
export function nextNote(D, c) {
  const r = M.changed(D, c);
  if (!r) return null;
  const why = r.kind === 'program' ? `, because ${programName(c)} has a rule` : '';
  return h('span.next', { 'data-k': 'next' }, `This connection: ${M.viaWord[c.via]}. Next time: ${M.nextWord[r.action]}${why}.`);
}

export const routeSays = (c) => c.says || ({ tunnel: 'Goes through the tunnel', direct: 'Goes straight from home', blocked: 'Blocked' }[c.via]) + (c.why ? `: ${c.why}` : '');

// Close, then the two things that could happen next time. After a change made here, Undo.
export function connActions(D, c) {
  const next = M.changed(D, c);
  const open = c.state === 'open' || c.state === 'opening';
  const undo = next && `${next.kind}|${next.match}` in D.ui.undo;
  const coming = next ? M.nextWord[next.action] : c.via;
  // Always the same two places: the route on the left, stopping it on the right.
  const offer = coming === 'tunnel' ? ['direct', 'block'] : coming === 'direct' ? ['tunnel', 'block'] : ['direct', 'tunnel'];
  const says = { direct: 'Next time this site skips the tunnel and sees your home address (D)', block: 'Next time this site will not load (B)', tunnel: 'Next time it goes through the tunnel' };
  const label = { direct: `Send ${c.host} direct next time`, block: `Block ${c.host} next time`, tunnel: `Send ${c.host} through the tunnel next time` };
  return [
    open ? btn('Close', 'close', c.id, '.flat', { title: 'Close it now (X)' }) : h('span.blank', { 'data-k': 'noclose' }),
    ...(undo ? [btn('Undo', 'undo', next.id, '.flat.wide2', { title: 'Put the rule back as it was' })]
      : offer.map((a) => btn(M.ACTIONS[a], 'ruleSite', a + '|' + c.id, '.flat', { title: says[a], 'aria-label': label[a] }))),
  ];
}

const openOnes = (D, kind, name) => (D.conns?.open || []).filter((c) => (kind === 'program' ? c.program === name : c.host === name));

// What can be done about one program or one site.
export function subject(D, kind, name) {
  const list = openOnes(D, kind, name);
  const r = kind === 'program' ? M.ruleFor(D, name, '') : M.ruleFor(D, '', name);
  const label = kind === 'program' ? name || 'Unknown program' : name;
  const moved = list.reduce((a, c) => a + c.down + c.up, 0);
  const changedNow = list.filter((c) => M.changed(D, c)).length;
  return h('div.detail', { 'data-k': 'subject:' + kind + name, role: 'region', 'aria-label': label },
    h('div.what', null,
      h('b', { title: label }, label),
      h('span.dim', null, `${M.plural(list.length, 'open connection')}, ${M.bytes(moved)} moved`),
      changedNow ? h('span.next', null, `${M.plural(changedNow, 'open connection')} ${changedNow === 1 ? 'keeps' : 'keep'} the old route until closed.`) : null),
    name ? h('div.seg', { role: 'group', 'aria-label': 'What happens next time' }, Object.entries(M.ACTIONS).map(([a, n]) =>
      h('button', { type: 'button', 'data-act': 'rule', 'data-arg': `${kind}|${a}|${name}`, 'data-k': 'rule:' + a, 'aria-pressed': String((r?.action || 'tunnel') === a) }, n))) : null,
    list.length ? sureBtn(D, `Close ${M.plural(list.length, 'connection')}`, 'Click again to close them', 'closeOf', kind + '|' + name, '') : null,
    btn('Done', 'sel', '', '.flat'));
}

// The trial minute: the same card on every page. The number is filled in by the page's own
// clock (app.js), so it does not jump with the answers from knet.
export function trialCard(D, secs) {
  const p = M.phase(D);
  const [ask, then] = p === 'gone' ? ['This page lost knet.', 'A trial you did not keep goes back by itself.']
    : p === 'on' ? ['Everything goes through knet now. Does your internet work?', 'Without Keep it goes back by itself.']
      : ['knet is trying everything for a minute, but the tunnel is not up.', 'Without Keep it goes back by itself.'];
  return h('section.trial', { 'data-k': 'trialcard', role: 'group', 'aria-label': 'Trial minute' },
    h('p.count', { 'data-k': 'count' }, h('span.secs', { 'data-k': 'secs' }, p === 'gone' ? '' : String(secs)), h('small', null, p === 'gone' ? '' : 'seconds left')),
    h('div.q', { 'data-k': 'q' }, h('b', null, ask), h('span', null, then)),
    p === 'gone' ? null : h('div.acts', { 'data-k': 'acts' }, btn('Go back now', 'disconnect', ''), btn('Keep', 'keep', '', '.pri')));
}
