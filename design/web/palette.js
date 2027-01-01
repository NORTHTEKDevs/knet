// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Ctrl+K: everything knet can do, by typing. Its own layer, untouched by the poll.
import { h } from './dom.js';

export function palette(all) {
  const layer = document.querySelector('#layer');
  if (layer.firstChild) return;
  const back = document.activeElement;
  let shown = [], at = 0;
  const input = h('input', { type: 'text', placeholder: 'What do you want to do?', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'pl', 'aria-label': 'Command', autocomplete: 'off', spellcheck: 'false' });
  const ul = h('ul', { id: 'pl', role: 'listbox' });
  const close = () => { scrim.remove(); if (back?.isConnected) back.focus(); };
  const run = (c) => { close(); c[2](); };
  const mark = () => {
    [...ul.children].forEach((li, i) => li.setAttribute('aria-selected', String(i === at)));
    input.setAttribute('aria-activedescendant', 'o' + at);
    ul.children[at]?.scrollIntoView({ block: 'nearest' });
  };
  function draw() {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    shown = all.filter((c) => words.every((w) => c[0].toLowerCase().includes(w)));
    at = 0;
    ul.replaceChildren(...(shown.length ? shown.map((c, i) => {
      const li = h('li', { role: 'option', id: 'o' + i }, h('span', null, c[0]), h('small', null, c[1]));
      li.addEventListener('click', () => run(c));
      return li;
    }) : [h('li.none', null, 'Nothing matches. Try "address" or "server".')]));
    mark();
  }
  input.addEventListener('input', draw);
  input.addEventListener('keydown', (e) => {
    const step = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0;
    if (step) { e.preventDefault(); at = (at + step + shown.length) % (shown.length || 1); mark(); }
    else if (e.key === 'Enter' && shown[at]) { e.preventDefault(); run(shown[at]); }
    else if (e.key === 'Escape') { e.preventDefault(); close(); }
    else if (e.key === 'Tab') e.preventDefault();
  });
  const scrim = h('div.scrim', null, h('div.pal', { role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Commands' }, input, ul));
  scrim.addEventListener('click', (e) => e.target === scrim && close());
  layer.append(scrim);
  draw();
  input.focus();
}
