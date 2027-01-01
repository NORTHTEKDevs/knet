// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// What the page tests need of a browser's document, over the tree that knet's own window holds.
// It draws nothing and lays nothing out: every place, style and word comes from the window
// (drive.kry "tree"). Lines of JSON in, lines of JSON out; see knetpage.py for the other end.
import vm from 'node:vm';
import readline from 'node:readline';

const px = (u) => u / 64;
const DISPLAY = ['none', 'block', 'inline', 'inline-block', 'flex', 'inline-flex', 'grid', 'table', 'table-row', 'table-cell', 'list-item', 'table-caption', 'table-row-group', 'table-header-group'];
// where these stand in a style of look.kry, by eight bytes
const S = { color: 0, size: 1, weight: 3, white: 9, visible: 12, cursor: 13, pointer: 14, select: 15, fill: 16, display: 27, position: 28, overX: 34, overY: 35, back: 67, opacity: 70, ellipsis: 72, outStyle: 99, outWidth: 100, outColor: 101, content: 103, anim: 109 };
const color = (v) => `rgba(${v >>> 24}, ${(v >>> 16) & 255}, ${(v >>> 8) & 255}, ${+((v & 255) / 255).toFixed(4)})`;
const rect = (x, y, w, h) => ({ x, y, left: x, top: y, width: w, height: h, right: x + w, bottom: y + h });

class Style {
  constructor(v) { this.v = v ?? []; }
  get(k) { return this.v[S[k]] ?? 0; }
  get color() { return color(this.get('color')); }
  get fill() { return this.get('fill') ? color(this.get('fill')) : 'none'; }
  get backgroundColor() { return color(this.get('back')); }
  get fontSize() { return px(this.get('size')) + 'px'; }
  get fontWeight() { return String(this.get('weight')); }
  get fontFamily() { return 'Inter, system-ui, sans-serif'; }
  get visibility() { return this.get('visible') === 1 ? 'visible' : 'hidden'; }
  get display() { return DISPLAY[this.get('display')] ?? 'block'; }
  get position() { return ['static', 'relative', 'absolute', 'fixed', 'sticky'][this.get('position')]; }
  get overflowX() { return ['visible', 'hidden', 'auto', 'clip'][this.get('overX')]; }
  get overflowY() { return ['visible', 'hidden', 'auto', 'clip'][this.get('overY')]; }
  get textOverflow() { return this.get('ellipsis') ? 'ellipsis' : 'clip'; }
  get outlineStyle() { return this.get('outStyle') ? 'solid' : 'none'; }
  get outlineWidth() { return px(this.get('outWidth')) + 'px'; }
  get opacity() { return String(this.get('opacity') / 1000); }
}

class Words {
  constructor(page, key) { this.page = page; this.key = key; this.nodeType = 3; }
  get data() { return this.text; }
  get textContent() { return this.text; }
  get parentElement() { return this.up; }
  get isConnected() { return this.page.all.get(this.key) === this; }
}

class El {
  constructor(page, key) { this.page = page; this.key = key; this.nodeType = 1; }
  // ---- what it is
  get tagName() { return /^(svg|path|rect|line|circle|polyline|text|g)$/.test(this.tag) ? this.tag : this.tag.toUpperCase(); }
  get id() { return this.attrs.get('id') ?? ''; }
  get className() { return this.attrs.get('class') ?? ''; }
  get classes() { return this.className.split(/\s+/).filter(Boolean); }
  get classList() { return { contains: (c) => this.classes.includes(c) }; }
  get dataset() { return new Proxy({}, { get: (_, k) => this.attrs.get('data-' + String(k).replace(/[A-Z]/g, (c) => '-' + c.toLowerCase())) }); }
  getAttribute(name) { return this.attrs.get(name) ?? null; }
  hasAttribute(name) { return this.attrs.has(name); }
  get disabled() { return this.attrs.has('disabled'); }
  get title() { return this.attrs.get('title') ?? ''; }
  get value() { return this.typed ?? this.attrs.get('value') ?? ''; }
  get isConnected() { return this.page.all.get(this.key) === this; }
  // ---- what is around and in it
  get parentElement() { return this.up; }
  get childNodes() { return this.kids; }
  get children() { return this.kids.filter((k) => k.nodeType === 1); }
  get textContent() { return this.kids.map((k) => k.textContent).join(''); }
  get innerText() { return inner(this).replace(/^\n+|\n+$/g, ''); }
  *under() { for (const k of this.kids) { yield k; if (k.nodeType === 1) yield* k.under(); } }
  querySelectorAll(sel) { const list = parse(sel); return [...this.under()].filter((n) => n.nodeType === 1 && fits(n, list)); }
  querySelector(sel) { const list = parse(sel); for (const n of this.under()) if (n.nodeType === 1 && fits(n, list)) return n; return null; }
  matches(sel) { return fits(this, parse(sel)); }
  closest(sel) { const list = parse(sel); for (let n = this; n; n = n.up) if (fits(n, list)) return n; return null; }
  contains(n) { for (let at = n; at; at = at.up) if (at === this) return true; return false; }
  // ---- where it is
  get cs() { return new Style(this.page.styles[this.style]); }
  get gone() { for (let n = this; n; n = n.up) if (n.hidden) return true; return false; }
  // the corner of its border box in the window, u
  at() {
    let x = this.box[0] + this.moved[0], y = this.box[1] + this.moved[1];
    if (!this.up) return [x, y];
    const [a, b] = this.up.at();
    return [a + x - this.up.scrolled[0], b + y - this.up.scrolled[1]];
  }
  getBoundingClientRect() { if (this.gone) return rect(0, 0, 0, 0); const [x, y] = this.at(); return rect(px(x), px(y), px(this.box[2]), px(this.box[3])); }
  getClientRects() { return this.gone ? [] : [this.getBoundingClientRect()]; }
  get flat() { return this.gone || this.cs.get('display') === 2; }
  get clientWidth() { return this.flat ? 0 : Math.round(px(this.box[6])); }
  get clientHeight() { return this.flat ? 0 : Math.round(px(this.box[7])); }
  get scrollWidth() { return this.flat ? 0 : Math.max(this.clientWidth, Math.round(px(this.box[8]))); }
  get scrollHeight() { return this.flat ? 0 : Math.max(this.clientHeight, Math.round(px(this.box[9]))); }
  get offsetWidth() { return this.gone ? 0 : Math.round(px(this.box[2])); }
  get offsetHeight() { return this.gone ? 0 : Math.round(px(this.box[3])); }
  get offsetParent() { let n = this.up; while (n?.up && n.cs.get('position') === 0) n = n.up; return n; }
  get offsetLeft() { return this.gone ? 0 : Math.round(px(this.at()[0] - (this.offsetParent?.at()[0] ?? 0))); }
  get offsetTop() { return this.gone ? 0 : Math.round(px(this.at()[1] - (this.offsetParent?.at()[1] ?? 0))); }
  get scrollTop() { return px(this.scrolled[1]); }
  set scrollTop(v) { this.scrolled[1] = Math.max(0, Math.min(v * 64, this.box[9] - this.box[7])); this.page.todo.push(['scroll', this.key, Math.round(this.scrolled[1])]); }
  focus() { this.page.who = this.key; this.page.todo.push(['focus', this.key]); }
  click() { this.page.todo.push(['press', this.key]); }
  dispatchEvent(e) {
    if (e.type !== 'drop') throw new Error('this window has no event "' + e.type + '"');
    this.page.todo.push(['drop', e.dataTransfer.files.map((f) => [f.name, f.text])]);
    return true;
  }
}

// The words as they show: a new line between blocks, a tab between cells, nothing that is hidden.
function inner(n) {
  if (n.nodeType === 3) return n.up.cs.get('visible') === 1 ? n.text : '';
  if (n.hidden || n.tag === 'svg' && !n.kids.some((k) => k.tag === 'text')) return '';
  if (n.tag === 'br') return '\n';
  if (n.tag === 'select') return n.kids.map((k) => k.textContent).join('\n');
  if (n.tag === 'input' || n.tag === 'progress') return '';
  const d = n.cs.get('display');
  const words = n.kids.map(inner).join(d === 8 ? '\t' : '');
  return d === 2 || d === 3 || d === 5 || d === 9 || !n.up ? words : words ? '\n' + words + '\n' : '';
}

// ---- selectors: tag, *, #id, .class, [attribute], the pseudo classes named here, and what joins them
const known = new Map();
function parse(sel) {
  let out = known.get(sel);
  if (out) return out;
  let i = 0;
  const name = () => { let s = ''; for (;;) { if (sel[i] === '\\') { s += sel[i + 1]; i += 2; } else if (i < sel.length && /[\w-]/.test(sel[i])) s += sel[i++]; else return s; } };
  const space = () => { let was = false; while (/\s/.test(sel[i] ?? '')) { i++; was = true; } return was; };
  const inside = () => { let depth = 1, from = ++i; for (; depth; i++) { if (sel[i] === '(') depth++; else if (sel[i] === ')') depth--; else if (i >= sel.length) throw new Error('selector: ' + sel); } return sel.slice(from, i - 1); };
  const one = () => {
    const tests = [];
    for (;;) {
      const c = sel[i];
      if (c === '*') { i++; tests.push(() => true); }
      else if (c === '#') { i++; const v = name(); tests.push((n) => n.id === v); }
      else if (c === '.') { i++; const v = name(); tests.push((n) => n.classes.includes(v)); }
      else if (c === '[') {
        i++; space(); const a = name(); space(); let how = '';
        while (sel[i] !== ']' && /[\^$*~|=]/.test(sel[i])) how += sel[i++];
        space(); let v = '';
        if (how) { if (/["']/.test(sel[i])) { const q = sel[i++]; while (sel[i] !== q) { if (sel[i] === '\\') i++; v += sel[i++]; } i++; } else v = name(); }
        space(); if (sel[i++] !== ']') throw new Error('selector: ' + sel);
        tests.push((n) => { const have = n.getAttribute(a); if (have === null) return false; return !how || (how === '=' ? have === v : how === '^=' ? have.startsWith(v) : how === '$=' ? have.endsWith(v) : how === '*=' ? have.includes(v) : have.split(/\s+/).includes(v)); });
      }
      else if (c === ':') {
        i++; if (sel[i] === ':') throw new Error('selector: ' + sel);
        const p = name(); const arg = sel[i] === '(' ? inside() : null;
        if (p === 'not') { const list = parse(arg); tests.push((n) => !fits(n, list)); }
        else if (p === 'is') { const list = parse(arg); tests.push((n) => fits(n, list)); }
        else if (p === 'has') { const rel = arg.trim(); tests.push((n) => rel[0] === '>' ? n.children.some((k) => k.matches(rel.slice(1))) : !!n.querySelector(rel)); }
        else if (p === 'disabled') tests.push((n) => n.disabled);
        else if (p === 'enabled') tests.push((n) => /^(button|input|select)$/.test(n.tag) && !n.disabled);
        else if (p === 'focus') tests.push((n) => (n.flags & 4) !== 0);
        else if (p === 'focus-visible') tests.push((n) => (n.flags & 2) !== 0);
        else if (p === 'hover') tests.push((n) => (n.flags & 1) !== 0);
        else if (p === 'first-child') tests.push((n) => n.up?.children[0] === n);
        else if (p === 'last-child') tests.push((n) => n.up?.children.at(-1) === n);
        else if (p === 'nth-child') tests.push((n) => n.up?.children.indexOf(n) === +arg - 1);
        else throw new Error('selector: ' + sel);
      }
      else if (/[\w\\-]/.test(c ?? '')) { const v = name().toLowerCase(); tests.push((n) => n.tag.toLowerCase() === v); }
      else return tests;
    }
  };
  const all = [];
  for (;;) {
    space();
    const steps = [{ join: '', tests: one() }];
    for (;;) {
      const gap = space();
      if (i >= sel.length || sel[i] === ',') break;
      let join = ' ';
      if (/[>+~]/.test(sel[i])) { join = sel[i++]; space(); } else if (!gap) throw new Error('selector: ' + sel);
      steps.push({ join, tests: one() });
    }
    if (steps.some((s) => !s.tests.length)) throw new Error('selector: ' + sel);
    all.push(steps);
    if (i >= sel.length) break;
    i++;
  }
  known.set(sel, all);
  return all;
}
function fits(n, list) { return list.some((steps) => reach(n, steps, steps.length - 1)); }
function reach(n, steps, i) {
  if (!n || !steps[i].tests.every((t) => t(n))) return false;
  if (!i) return true;
  const join = steps[i].join;
  if (join === '>') return reach(n.up, steps, i - 1);
  const before = n.up ? n.up.children.slice(0, n.up.children.indexOf(n)) : [];
  if (join === '+') return reach(before.at(-1), steps, i - 1);
  if (join === '~') return before.some((b) => reach(b, steps, i - 1));
  for (let at = n.up; at; at = at.up) if (reach(at, steps, i - 1)) return true;
  return false;
}

// ---- roles and names, as a screen reader would hear them
const flat = (s) => s.replace(/\s+/g, ' ').trim();
function role(n) {
  const own = n.getAttribute('role');
  if (own) return own;
  if (n.tag === 'input') return { search: 'searchbox', number: 'spinbutton', password: '', file: 'button', checkbox: 'checkbox' }[n.getAttribute('type') ?? ''] ?? 'textbox';
  if (n.tag === 'th') return n.getAttribute('scope') === 'row' ? 'rowheader' : 'columnheader';
  if (n.tag === 'a') return n.hasAttribute('href') ? 'link' : '';
  return { button: 'button', select: 'combobox', option: 'option', table: 'table', h1: 'heading', h2: 'heading', nav: 'navigation', main: 'main', progress: 'progressbar', li: 'listitem', ul: 'list' }[n.tag] ?? '';
}
const heard = (n) => { for (let at = n; at; at = at.up) if (at.getAttribute('aria-hidden') === 'true' || at.hidden) return false; return n.cs.get('visible') === 1; };
function told(n) { return n.nodeType === 3 ? n.text : n.getAttribute('aria-hidden') === 'true' || n.hidden ? '' : n.getAttribute('aria-label') ?? n.kids.map(told).join(n.cs.get('display') === 2 ? '' : ' '); }
function name(n) {
  const by = n.getAttribute('aria-labelledby');
  if (by) return flat(by.split(/\s+/).map((id) => { const x = n.page.root.querySelector('#' + id); return x ? told(x) : ''; }).join(' '));
  const own = n.getAttribute('aria-label');
  if (own) return flat(own);
  const label = n.closest('label');
  if (label && label !== n) return flat(told(label));
  const text = /^(input|select|table|progress)$/.test(n.tag) ? '' : flat(told(n));
  return text || flat(n.getAttribute('title') ?? '');
}
// wanted: null, ['is', text], ['in', text] or ['re', source, flags]
function meets(have, wanted, exact) {
  if (!wanted) return true;
  if (wanted[0] === 're') return new RegExp(wanted[1], wanted[2]).test(have);
  return exact ? have === flat(wanted[1]) : have.toLowerCase().includes(flat(wanted[1]).toLowerCase());
}

// ---- one window
class Page {
  constructor(base) {
    this.base = base; this.all = new Map(); this.styles = []; this.todo = []; this.frames = []; this.watchers = [];
    this.facts = {}; this.who = '0';
    const page = this, win = {};
    const doc = {
      get body() { return page.root; }, get documentElement() { return page.root; },
      get activeElement() { return page.all.get(page.who) ?? page.root; },
      querySelector: (s) => { const list = parse(s); return page.root && fits(page.root, list) ? page.root : page.root.querySelector(s); },
      querySelectorAll: (s) => [...(fits(page.root, parse(s)) ? [page.root] : []), ...page.root.querySelectorAll(s)],
      createTreeWalker: (top) => { const it = top.under(); return { nextNode() { for (;;) { const { value, done } = it.next(); if (done) return null; if (value.nodeType === 3) return value; } } }; },
      createRange: () => ({ selectNodeContents(n) { this.n = n; }, getClientRects() { return page.pieces(this.n); } }),
      elementFromPoint: (x, y) => { let best = null; const go = (n) => { if (n.hidden) return; const r = n.getBoundingClientRect(); if (n.cs.get('visible') === 1 && n.cs.get('pointer') === 1 && x >= r.left && x < r.right && y >= r.top && y < r.bottom) best = n; n.children.forEach(go); }; go(page.root); return best; },
      getAnimations: () => page.facts.busy ? [{ playState: 'running' }] : [],
      fonts: { ready: Promise.resolve() },
    };
    Object.assign(win, {
      document: doc, console, NodeFilter: { SHOW_TEXT: 4 }, performance: { now: () => Date.now() - page.born }, setTimeout, clearTimeout, URL,
      getComputedStyle: (e, part) => new Style(page.styles[part === '::before' ? e.before : part === '::after' ? e.after : e.style]),
      requestAnimationFrame: (f) => { page.frames.push(f); page.live = true; },
      MutationObserver: class { constructor(f) { this.f = f; } observe(n) { page.watchers.push({ n, f: this.f, was: n.textContent }); page.live = true; } },
      getSelection: () => ({ toString: () => page.facts.marked, removeAllRanges() { page.todo.push(['none']); }, selectAllChildren(n) { page.todo.push(['mark', n.key]); } }),
      navigator: { clipboard: { readText: async () => page.facts.clip } },
      sessionStorage: { getItem: () => page.base },
      DataTransfer: class { constructor() { this.files = []; this.items = { add: (f) => this.files.push(f) }; } },
      File: class { constructor(parts, name) { this.text = parts.join(''); this.name = name; } },
      DragEvent: class { constructor(type, more) { this.type = type; Object.assign(this, more); } },
      // straight to the practice knet; its key is got with the same code as the window's
      fetch: async (where, how = {}) => {
        const headers = { ...how.headers };
        if ('X-Knet-Key' in headers) {
          page.key ??= (await (await fetch(new URL('/api/hello', page.base), { method: 'POST', body: '{"code":"mock"}' })).json()).key;
          headers['X-Knet-Key'] = page.key;
        }
        return fetch(new URL(where, page.base), { ...how, headers });
      },
    });
    Object.defineProperty(win, 'innerWidth', { get: () => page.facts.w * 96 / page.facts.dpi });
    Object.defineProperty(win, 'innerHeight', { get: () => page.facts.h * 96 / page.facts.dpi });
    win.window = win;
    this.born = Date.now();
    this.vm = vm.createContext(win);
  }

  take(dump) {
    const { tree, styles, ...facts } = dump;
    this.facts = facts; this.styles = styles; this.who = facts.who;
    const seen = new Map();
    const make = (d, up) => {
      const [kind, key] = d;
      let n = this.all.get(key);
      if (!n || n.nodeType !== (kind === 2 ? 3 : 1)) n = kind === 2 ? new Words(this, key) : new El(this, key);
      seen.set(key, n);
      n.up = up;
      if (kind === 2) { n.text = d[2]; return n; }
      n.tag = d[2]; n.flags = d[3]; n.attrs = new Map();
      for (let i = 0; i < d[4].length; i += 2) n.attrs.set(d[4][i], d[4][i + 1]);
      [n.style, n.before, n.after, n.box] = d.slice(5, 9);
      n.hidden = d[9] === 1; n.scrolled = d[10] || [0, 0]; n.moved = d[11]; n.typed = d[12]; n.lines = d[13];
      n.kids = d[14].map((k) => make(k, n));
      return n;
    };
    this.root = make(tree, null);
    this.all = seen;
    for (const w of this.watchers) { const is = w.n.textContent; if (is !== w.was) { w.was = is; w.f(); } }
    for (const f of this.frames.splice(0)) f(performance.now());
  }

  // Where the pieces of these words lie, one box for each line.
  pieces(n) {
    if (n.nodeType === 1) return [...n.under()].filter((k) => k.nodeType === 3).flatMap((k) => this.pieces(k));
    for (let b = n.up; b; b = b.up) {
      if (b.gone) return [];
      const mine = b.lines.filter((l) => l[0] === n.key);
      if (!mine.length) continue;
      const [x, y] = b.at();
      return mine.map((l) => rect(px(x + l[3]), px(y + l[4]), px(l[5]), px(l[6])));
    }
    return [];
  }

  // A chain of steps to elements: ['css', selector], ['role', role, name, exact], ['label', text, exact],
  // ['text', wanted], ['has', chain], ['nth', i].
  find(chain, from = [this.root]) {
    let list = from;
    for (const [kind, a, b, c] of chain) {
      const under = () => { const out = new Set(); for (const f of list) for (const n of f.under()) if (n.nodeType === 1) out.add(n); if (list[0] === this.root && kind !== 'has') out.add(this.root); return [...out]; };
      if (kind === 'css') { const s = parse(a); list = under().filter((n) => fits(n, s)); }
      else if (kind === 'role') list = under().filter((n) => role(n) === a && heard(n) && meets(name(n), b, c));
      else if (kind === 'label') list = under().filter((n) => /^(input|select|button)$/.test(n.tag) && meets(name(n), a, b));
      else if (kind === 'text') list = list.filter((n) => meets(flat(n.textContent), a));
      else if (kind === 'has') list = list.filter((n) => this.find(a, [n]).length);
      else if (kind === 'nth') { const n = list.at(a); list = n ? [n] : []; }
      else throw new Error('step ' + kind);
      if (kind === 'css' || kind === 'role' || kind === 'label') list.sort((x, y) => order(x, y));
    }
    return list;
  }

  tell(n) {
    const r = n.getBoundingClientRect();
    return {
      key: n.key, tag: n.tag, box: [r.left, r.top, r.width, r.height], seen: !n.gone && r.width > 0 && r.height > 0 && n.cs.get('visible') === 1, enabled: !n.disabled,
      focus: n.key === this.facts.who, value: n.tag === 'input' || n.tag === 'select' ? n.value : null, type: n.getAttribute('type'),
      text: n.textContent, shown: n.innerText, attrs: Object.fromEntries(n.attrs),
      options: n.tag === 'select' ? n.children.map((o) => [o.getAttribute('value') ?? '', flat(o.textContent)]) : null,
    };
  }
}
const spot = (n) => { const out = []; for (let at = n; at.up; at = at.up) out.unshift(at.up.kids.indexOf(at)); return out; };
function order(a, b) { const x = spot(a), y = spot(b); for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i]; return x.length - y.length; }

// ---- the wire
const pages = new Map();
const OPS = {
  open: ({ base }, id) => { pages.set(id, new Page(base)); },
  close: (_, id) => { pages.delete(id); },
  tree: ({ tree }, id) => { const p = pages.get(id); p.take(tree); return p.facts; },
  find: ({ chain }, id) => pages.get(id).find(chain).map((n) => pages.get(id).tell(n)),
  inside: ({ key, top }, id) => { const p = pages.get(id), a = p.all.get(top), b = p.all.get(key); return !!a && !!b && a.contains(b); },
  eval: async ({ script, key, arg, has }, id) => {
    const p = pages.get(id);
    let v = vm.runInContext('(' + script + ')', p.vm);
    if (typeof v === 'function') v = key ? v(p.all.get(key)) : has ? v(arg) : v();
    v = await v;
    const todo = p.todo.splice(0);
    return { value: v === undefined || typeof v === 'object' && v !== null && (v.nodeType || v === p.vm) ? null : v, todo, live: !!p.live };
  },
};
const lines = readline.createInterface({ input: process.stdin });
lines.on('line', async (line) => {
  const { id, page, op, ...more } = JSON.parse(line);
  let out;
  try { out = { id, ok: await OPS[op](more, page) ?? null }; } catch (e) { out = { id, bad: String(e?.stack ?? e).slice(0, 700) }; }
  process.stdout.write(JSON.stringify(out) + '\n');
});
lines.on('close', () => process.exit(0));
