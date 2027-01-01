// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Down and up over the last five minutes. Two series, one axis, bytes per second.
import { h, s } from './dom.js';
import * as M from './model.js';
import { loading } from './parts.js';

const N = 300;
export function chart(D, old) {
  const down = D.history?.down || [], up = D.history?.up || [];
  const W = D.ui.chartW || 360, H = D.ui.chartH || 84, R = 42, T = 16, B = 15;
  const TIP = 128;
  const max = Math.max(1e4, ...down, ...up) * 1.15;
  const x = (i) => (i / (N - 1)) * (W - R), y = (v) => T + (1 - v / max) * (H - T - B);
  const last = (a) => a[a.length - 1] || 0;
  const at = D.ui.hover;
  const pad = (a) => Array(Math.max(0, N - a.length)).fill(0).concat(a.slice(-N));
  const d = pad(down), u = pad(up);
  // The two end labels: beside their line ends, never on top of each other.
  const ly = [last(d), last(u)].map((v) => Math.min(H - B - 2, Math.max(8, y(v))));
  if (Math.abs(ly[0] - ly[1]) < 12) {
    const low = Math.max(20, ly[0], ly[1]), top = ly[0] <= ly[1] ? 0 : 1;
    ly[top] = low - 12; ly[1 - top] = low;
  }
  const line = (a, cls, name, ty) => [
    s('polyline', { class: 'ln ' + cls, points: a.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(' ') }),
    s('circle', { class: 'end ' + cls, cx: x(N - 1), cy: y(last(a)), r: 3.5 }),
    s('text', { x: W - R + 8, y: ty + 4 }, name),
  ];
  const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': `Traffic over the last five minutes. Now down ${M.rate(last(d))}, up ${M.rate(last(u))}. Left and right arrows read earlier values.`, tabindex: '0', 'data-k': 'plot' },
    [0, .5, 1].map((f, i) => s('line', { class: i ? 'grid' : 'base', x1: 0, x2: W - R, y1: y(max / 1.15 * f), y2: y(max / 1.15 * f) })),
    s('text', { x: 0, y: y(max / 1.15) - 5 }, M.rate(max / 1.15)),
    s('text', { x: 0, y: H - 2 }, '5 minutes ago'),
    s('text', { x: W - R, y: H - 2, 'text-anchor': 'end' }, 'now'),
    line(d, 'down', 'Down', ly[0]), line(u, 'up', 'Up', ly[1]),
    at === null || at === undefined ? null : s('line', { class: 'cross', x1: x(at), x2: x(at), y1: T, y2: H - B }));
  const table = () => h('table', { 'data-k': 'ctable' }, h('tr', null, h('th', null, 'When'), h('th', null, 'Down'), h('th', null, 'Up')),
    [299, 240, 180, 120, 60, 0].map((i) => h('tr', null, h('td', null, i === 299 ? 'Now' : `${Math.round((299 - i) / 60)} min ago`), h('td', null, M.rate(d[i])), h('td', null, M.rate(u[i])))));
  // Five minutes of nothing are said, not drawn.
  const still = D.history && !old && !down.some(Boolean) && !up.some(Boolean);
  if (still) return h('section.card.panel.traffic', { 'data-k': 'traffic', 'aria-label': 'Traffic' }, h('div.phead', null, h('h2', null, 'Traffic')),
    h('p.none', { 'data-k': 'still' }, M.phase(D) === 'on' ? 'Nothing has moved through knet yet.' : 'What goes through knet is drawn here while it is on.'));
  return h('section.card.panel.traffic' + (old ? '.old' : ''), { 'data-k': 'traffic', 'aria-label': 'Traffic' },
    h('div.phead', null, h('h2', null, 'Traffic'),
      old ? h('span.key', null, 'Not live') : [h('span.key.down', null, h('i'), `Down ${M.rate(last(d))}`), h('span.key.up', null, h('i'), `Up ${M.rate(last(u))}`)],
      h('button.btn.flat.small', { type: 'button', 'data-act': 'table', 'data-k': 'table', 'aria-pressed': String(!!D.ui.table) }, D.ui.table ? 'Chart' : 'Table')),
    !D.history && D.err.history ? loading(D, 'history') : D.ui.table ? table() : h('div.plot', { 'data-k': 'plotbox' }, svg,
      // Right of the line, or left of it when there is no room.
      at === null || at === undefined ? null : h('div.tip', { style: { left: Math.max(0, x(at) + 10 + TIP > W ? x(at) - 10 - TIP : x(at) + 10) + 'px', width: TIP + 'px' } },
        h('b', null, M.clock((D.state.now || Date.now() / 1000) - (N - 1 - at))), h('span', null, `Down ${M.rate(d[at])}`), h('span', null, `Up ${M.rate(u[at])}`))));
}
// Which second the pointer is over.
export const hoverAt = (svg, clientX) => {
  const r = svg.getBoundingClientRect();
  return Math.max(0, Math.min(N - 1, Math.round(((clientX - r.left) / (r.width - 42)) * (N - 1))));
};
