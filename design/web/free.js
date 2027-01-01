// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// The free servers: the list of countries, in the tile on Home and on the servers page.
import { h, icon } from './dom.js';
import * as M from './model.js';
import { btn, loading } from './parts.js';

const ALSO = { GB: 'uk england britain', US: 'usa america', NL: 'holland', KR: 'korea', CZ: 'czech republic', AE: 'uae' };
const plain = (t) => t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
export const fits = (D, name) => plain(' ' + name).includes(' ' + plain(D.ui.find).trim());
export const found = (D) => (D.free?.countries || []).filter((c) => fits(D, `${M.landName(D, c.code)} ${ALSO[c.code] || ''}`));
// Typing is worth its place only when the list is long.
export const finder = (D) => ((D.free?.countries.length || 0) > 8 ? h('input', { type: 'search', 'data-k': 'find', 'data-in': 'find', value: D.ui.find, placeholder: 'Find a country', 'aria-label': 'Find a country', autocomplete: 'off', spellcheck: 'false' }) : null);

const land = (D, code, name, aside, title, under) => h('button.land' + (under ? '.tall' : ''), { type: 'button', 'data-act': 'land', 'data-arg': code, 'data-k': 'land:' + code, 'aria-pressed': String(M.free(D) && M.chosen(D) === code), title },
  icon('check'), h('span.cut', null, name, under ? h('small', null, under) : null), aside ? h('small', null, aside) : null);
const at = (D, c) => land(D, c.code, M.landName(D, c.code), c.ms === null ? '' : `${(c.ms / 1000).toFixed(2)} s`, c.ms === null ? null : 'How long a question and its answer take');
const lands = (D, list) => h('div.lands', { 'data-k': 'lands' }, list.map((c) => at(D, c)));

const donate = () => h('a', { href: 'https://riseup.net/donate', target: '_blank', rel: 'noopener noreferrer' }, 'riseup.net/donate');
const WHO = {
  riseup: (small) => [h('b', null, 'Riseup'), small ? ' is a non-profit that lives on donations. It says it keeps no record of your address.'
    : [' is a non-profit in Seattle. It says it keeps no record of your address, and it lives on donations: ', donate()]],
  volunteer: (small) => [h('b', null, 'Volunteers'), small ? ' are strangers. They can see which sites you visit.'
    : [' lend these computers. They are strangers who can see which sites you visit, and not all of them answer. ', btn('More', 'strangers', '', '.flat.inline')]],
};

// How old the list is, when that matters or there is room for it.
export function listAge(D, small) {
  const F = D.free, now = D.state.now;
  if (!F?.at) return null;
  const busy = F.loading || D.ui.busy === 'free', old = now - F.at > 3 * 86400;
  if (small && !old && !F.says) return null;
  return h('p.age', { 'data-k': 'age' }, h('span', null, busy ? 'Getting a newer list.' : `${F.says ? F.says + ' ' : ''}This list is from ${M.day(F.at, now)}.${old ? ' Some of these servers may be gone.' : ''}`),
    busy || (small && !F.says) ? null : btn(F.says ? 'Try again' : 'Get a new one', 'freeLoad', '', '.flat.inline'));
}

export function countries(D, small) {
  const F = D.free, busy = F?.loading || D.ui.busy === 'free';
  if (!F && D.err.free) return loading(D, 'free');
  if (!F?.countries.length) {
    return F?.says && !busy ? h('div.note.bad', { 'data-k': 'nolist', role: 'alert' }, h('p', null, F.says), btn('Try again', 'freeLoad', ''))
      : h('div.from', { 'data-k': 'ghost', role: 'status' }, h('p', null, 'Getting the list of free servers.'), h('div.lands.ghost', { 'aria-hidden': 'true' }, [1, 2, 3, 4, 5, 6].map(() => h('i'))));
  }
  const list = found(D), part = (who, some) => (some.length ? h('section.from', { 'data-k': 'from:' + who }, h('p', null, WHO[who](small)), lands(D, some)) : null);
  const now = M.free(D) && !M.chosen(D) && M.phase(D) === 'on' ? `${M.here(D)} now` : '';
  return [
    D.ui.find.trim() || !M.lacking(D) ? null : h('p.nofind', { 'data-k': 'lacking' }, `There is no free server in ${M.the(M.lacking(D))} right now.`),
    D.ui.find.trim() ? null : h('div.lands.first', { 'data-k': 'first' }, land(D, '', 'Fastest', now, null, M.fastest(D))),
    part('riseup', list.filter((c) => c.by !== 'volunteer')),
    part('volunteer', list.filter((c) => c.by === 'volunteer')),
    list.length ? null : h('p.nofind', { 'data-k': 'nofind' }, `No free server in "${D.ui.find.trim()}".`),
    listAge(D, small),
  ].filter(Boolean);
}

// Home while it is off: the few countries most people choose from, one press each. In a
// large window there is room for all of them.
export function quick(D) {
  if (D.ui.wide) return h('section.card.panel.quick.tall', { 'data-k': 'quick', 'aria-label': 'Countries' }, h('div.phead', null, h('h2', null, 'Countries')), finder(D), h('div.scroll', { 'data-k': 'scroll' }, countries(D, true)));
  const list = D.free?.countries || [], some = list.filter((c) => c.by !== 'volunteer' || c.code === M.chosen(D));
  return h('section.card.panel.quick', { 'data-k': 'quick', 'aria-label': 'Countries' },
    h('div.phead', null, h('h2', null, 'Countries'), list.length > some.length ? btn(`All ${list.length} countries`, 'go', 'servers', '.flat.small') : null),
    some.length ? h('div.lands', { 'data-k': 'lands' }, land(D, '', 'Fastest', '', M.fastest(D)), some.map((c) => at(D, c))) : countries(D, true));
}

// Who runs the servers, before the first one is used. True for a yes.
export const strangers = (name, ask) => card(name ? `The servers in ${M.the(name)} belong to volunteers` : 'Servers of volunteers', [
  fact('eye', 'Strangers run them', 'They, and the project that lists them (VPN Gate, at a university in Japan), can see your home address and which sites you visit. The project keeps your address for three months or more, and each volunteer\'s computer keeps where you went for two weeks or more.'),
  fact('lock', 'What you type stays private', 'On https sites, which is nearly all of them, only you and the site can read it.'),
  fact('clock', 'Slower, and not always there', 'Only some of them work at any moment. knet tries one after the other.'),
], ask ? [['Not now', '', false], ['Use them', '.pri', true]] : [['Done', '.pri', false]]);
// The same for Riseup, which is asked for the first time knet is switched on.
export const riseup = () => card('These free servers belong to Riseup', [
  fact('heart', 'A small non-profit that lives on donations', ['Riseup, in Seattle, lets everybody use its servers without an account. It says one person costs it about 60 dollars a year. If you use them, please give something: ', donate(), '.']),
  fact('eye', 'It can see where you go', 'Riseup can see your home address and which sites you visit. It says it keeps no record of your address. What you type on https sites stays private.'),
  fact('clock', 'It promises nothing', 'Riseup did not make knet and does not answer for it. Its servers can be slow, or gone, at any time.'),
], [['Not now', '', false], ['Use Riseup', '.pri', true]]);

const fact = (ic, title, text) => h('li', null, icon(ic), h('div', null, h('b', null, title), h('p', null, text)));
function card(title, facts, acts) {
  const layer = document.querySelector('#layer'), back = document.activeElement;
  if (layer.firstChild) return Promise.resolve(false);
  return new Promise((done) => {
    const end = (yes) => { scrim.remove(); if (back?.isConnected) back.focus(); done(yes); };
    const say = ([label, cls, yes]) => { const b = h('button.btn' + cls, { type: 'button' }, label); b.addEventListener('click', () => end(yes)); return b; };
    const box = h('div.ask2', { role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'askt', tabindex: '-1' },
      h('h2', { id: 'askt' }, title), h('ul', null, facts), h('div.acts', null, acts.map(say)));
    const scrim = h('div.scrim.mid', null, box);
    // the second half of a double click that opened the card is no answer to it
    scrim.addEventListener('click', (e) => e.target === scrim && e.detail < 2 && end(false));
    scrim.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { e.preventDefault(); end(false); }
      if (e.key !== 'Tab') return;
      const b = [...box.querySelectorAll('a, button')], at = b.indexOf(document.activeElement);
      e.preventDefault();
      b[(at + (e.shiftKey ? -1 : 1) + b.length) % b.length].focus();
    });
    layer.append(scrim);
    box.focus();
  });
}
