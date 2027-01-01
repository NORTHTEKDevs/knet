// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Elements, icons, and a small patcher: every view is built fresh and then laid over
// what is on screen, so nodes that did not change (and focus, scroll, typing) stay.
const SVG = 'http://www.w3.org/2000/svg';
const BIDI = /[\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

function fill(e, props, kids) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'style') Object.assign(e.style, v);
    else if (k === 'value') { e.setAttribute('data-v', v); e.value = v; }
    else if (k === 'class') e.setAttribute('class', v);
    else e.setAttribute(k, v === true ? '' : v);
  }
  // Names come from outside: text only, and without the marks that reorder letters.
  e.append(...kids.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false && c !== '').map((c) => (typeof c === 'string' ? c.replace(BIDI, '') : c)));
  if (props && props.value !== undefined && e.tagName === 'SELECT') e.value = props.value;
  return e;
}

// h('button.btn.pri', {...}, kids)
export function h(tag, props, ...kids) {
  const [name, ...cls] = tag.split('.');
  const e = document.createElement(name || 'div');
  if (cls.length) e.className = cls.join(' ');
  if (props && props.class) e.classList.add(...props.class.split(' ').filter(Boolean));
  return fill(e, { ...props, class: null }, kids);
}
export const s = (tag, props, ...kids) => fill(document.createElementNS(SVG, tag), props, kids);

const ICONS = {
  home: 'M4 11l8-7 8 7M6 10v10h12V10',
  list: 'M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01',
  at: 'M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0zM16 8v5a2.5 2.5 0 0 0 5 0v-1a9 9 0 1 0-4 7.5',
  server: 'M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01',
  rules: 'M6 3v6a4 4 0 0 0 4 4h8M15 10l3 3-3 3M6 13v8',
  tools: 'M15 4a5 5 0 0 0-5 7l-6 6 3 3 6-6a5 5 0 0 0 7-5l-3 3-3-1-1-3z',
  events: 'M12 7v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z',
  gear: 'M4 7h9M19 7h1M4 17h1M11 17h9M16 4.5v5M8 14.5v5',
  search: 'M17 11a6 6 0 1 1-12 0 6 6 0 0 1 12 0zM20 20l-4.5-4.5',
  chev: 'M7 10l5 5 5-5',
  laptop: 'M5 6h14v10H5zM3 19h18',
  wifi: 'M3 9a13 13 0 0 1 18 0M6 13a8 8 0 0 1 12 0M9.5 16.5a3.5 3.5 0 0 1 5 0M12 20h.01',
  globe: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
  check: 'M5 13l4 4L19 7',
  warn: 'M12 4l9 16H3zM12 10v4M12 17h.01',
  x: 'M6 6l12 12M18 6L6 18',
  clock: 'M12 8v4l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z',
  dot: 'M12 12h.01',
  apps: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  renew: 'M20 11a8 8 0 0 0-14.5-3.5L4 9M4 4v5h5M4 13a8 8 0 0 0 14.5 3.5L20 15M20 20v-5h-5',
  pause: 'M9 6v12M15 6v12',
  eye: 'M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0z',
  lock: 'M6 11h12v9H6zM9 11V8a3 3 0 0 1 6 0v3',
  file: 'M6 3h8l4 4v14H6zM14 3v4h4',
  heart: 'M12 20c-4.6-3.1-8-6.3-8-10a4.4 4.4 0 0 1 8-2.5a4.4 4.4 0 0 1 8 2.5c0 3.7-3.4 6.9-8 10z',
  shield: 'M12 3l7.5 2.8v5.4c0 4.7-3 8.2-7.5 9.8-4.5-1.6-7.5-5.1-7.5-9.8V5.8z',
  shieldOn: 'M12 3l7.5 2.8v5.4c0 4.7-3 8.2-7.5 9.8-4.5-1.6-7.5-5.1-7.5-9.8V5.8zM8.8 12l2.3 2.3 4.2-4.5',
  shieldWarn: 'M12 3l7.5 2.8v5.4c0 4.7-3 8.2-7.5 9.8-4.5-1.6-7.5-5.1-7.5-9.8V5.8zM12 8v4.5M12 15.5h.01',
  shieldBad: 'M12 3l7.5 2.8v5.4c0 4.7-3 8.2-7.5 9.8-4.5-1.6-7.5-5.1-7.5-9.8V5.8zM9.5 9.5l5 5M14.5 9.5l-5 5',
  shieldPause: 'M12 3l7.5 2.8v5.4c0 4.7-3 8.2-7.5 9.8-4.5-1.6-7.5-5.1-7.5-9.8V5.8zM10.3 9.5v5M13.7 9.5v5',
};
export const icon = (n) => s('svg', { class: 'i i-' + n, viewBox: '0 0 24 24', 'aria-hidden': 'true' }, s('path', { d: ICONS[n] }));

const keyOf = (n) => (n.nodeType === 1 ? n.getAttribute('data-k') : null);
const fits = (a, b) => a.nodeType === b.nodeType && a.nodeName === b.nodeName && keyOf(a) === keyOf(b);

export function patch(parent, next) {
  const focused = document.activeElement;
  walk(parent, next);
  if (focused && focused !== document.body && focused.isConnected && document.activeElement !== focused) focused.focus({ preventScroll: true });
}

function walk(parent, next) {
  const fresh = !parent.firstChild;
  const keyed = new Map();
  for (const c of parent.childNodes) if (keyOf(c)) keyed.set(keyOf(c), c);
  const wanted = new Set(next.map(keyOf).filter(Boolean));
  for (const c of [...parent.childNodes]) if (keyOf(c) && !wanted.has(keyOf(c))) c.remove();
  let rolled = 0;
  next.forEach((n, i) => {
    const at = parent.childNodes[i];
    const k = keyOf(n);
    let old = k ? keyed.get(k) : at;
    if (old && old.parentNode === parent && fits(old, n)) {
      if (old !== at) parent.insertBefore(old, at || null);
      same(old, n);
    } else {
      // A character of an address that is new rolls in; the first drawing does not.
      if (!fresh && n.nodeType === 1 && n.hasAttribute('data-roll')) {
        n.classList.add('roll');
        n.style.animationDelay = rolled++ * 14 + 'ms';
      }
      parent.insertBefore(n, at || null);
    }
  });
  while (parent.childNodes.length > next.length) parent.lastChild.remove();
}

function same(old, n) {
  if (old.nodeType === 3) { if (old.data !== n.data) old.data = n.data; return; }
  const rolls = old.hasAttribute('data-roll');
  const moved = old.getAttribute('data-v') !== n.getAttribute('data-v');
  for (const a of [...old.attributes]) if (a.name !== 'style' && !n.hasAttribute(a.name) && !(rolls && a.name === 'class')) old.removeAttribute(a.name);
  for (const a of n.attributes) if (a.name !== 'style' && !(rolls && a.name === 'class') && old.getAttribute(a.name) !== a.value) old.setAttribute(a.name, a.value);
  if (!rolls && old.style.cssText !== n.style.cssText) old.style.cssText = n.style.cssText;
  walk(old, [...n.childNodes]);
  // A field follows the page's own value, except one being typed in whose value only knet knows.
  if ('value' in n && old.value !== n.value && (moved || old.dataset.in || old !== document.activeElement)) old.value = n.value;
}
