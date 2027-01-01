// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Northtek
// Added to the end of design/web/app.js while recording: gives out what the page shows and why.
;(() => {
  const F = ('display position top right bottom left z-index margin-top margin-right margin-bottom margin-left padding-top padding-right padding-bottom padding-left ' +
    'border-top-width border-right-width border-bottom-width border-left-width border-top-style border-right-style border-bottom-style border-left-style ' +
    'border-top-color border-right-color border-bottom-color border-left-color border-top-left-radius border-top-right-radius border-bottom-right-radius border-bottom-left-radius ' +
    'background-color background-image box-shadow color opacity visibility overflow-x overflow-y ' +
    'font-size font-weight line-height letter-spacing font-variant-numeric text-align white-space-collapse text-wrap-mode text-wrap-style overflow-wrap text-overflow text-decoration-line vertical-align ' +
    'flex-direction flex-wrap flex-grow flex-shrink flex-basis align-items align-self align-content justify-content justify-items row-gap column-gap ' +
    'column-width transform cursor pointer-events user-select outline-style outline-width outline-color outline-offset fill stroke stroke-width').split(' ');
  const r64 = (x) => Math.round(x * 64) / 64;
  const box = (r) => [r64(r.left), r64(r.top), r64(r.width), r64(r.height)];
  function own() {
    const o = {}, put = (k, v) => { if (v !== null && v !== undefined && v !== false) o[k] = v === true ? '1' : String(v); };
    const some = (k, v) => { if (v) put(k, v); };
    put('page', ui.page);
    if (ui.sel) put('sel', [ui.sel.type, ...('id' in ui.sel ? [ui.sel.id] : 'name' in ui.sel ? [ui.sel.name] : [])].join('|'));
    put('menu', ui.menu); put('wide', ui.wide); put('sure', ui.sure); put('busy', ui.busy); put('hover', ui.hover); put('table', ui.table);
    for (const [k, v] of Object.entries(ui.later)) put('later.' + k, v);
    for (const [k, v] of Object.entries(ui.more)) put('more.' + k, v);
    if (ui.hold) o.hold = ui.hold.join(',');
    some('q', ui.q); put('filter', ui.filter); put('tool', ui.tool); some('add', ui.add); put('otherDns', ui.otherDns);
    some('pairError', ui.pairError); some('wayError', ui.wayError.join('\n')); some('installNote', ui.installNote); put('renaming', ui.renaming);
    for (const [k, v] of Object.entries(ui.tested)) o['tested.' + k] = v;
    for (const [k, v] of Object.entries(ui.undo)) o['undo.' + k] = v ?? '';
    some('find', ui.find); if (ui.login) o.login = ui.login.map((x) => x.name).join('\n'); some('loginError', ui.loginError); put('was', ui.was);
    if (ui.turning !== null) o.turning = ui.turning ? '1' : '0';
    for (const [k, v] of Object.entries(ui.form)) o['form.' + k] = v ?? '';
    put('chartW', ui.chartW); put('chartH', ui.chartH); put('liveRows', ui.liveRows);
    put('gone', D.gone); if (D.why !== null) o.why = D.why; some('closed', closed);
    for (const [k, v] of Object.entries(D.err)) o['err.' + k] = v;
    if (trialEnd !== null) o.trial = String(secsLeft());
    return o;
  }
  function look(withStyle) {
    const styles = [], known = new Map(), range = document.createRange();
    const style = (cs) => {
      const t = F.map((f) => cs.getPropertyValue(f)), k = t.join('\u0001');
      if (!known.has(k)) { known.set(k, styles.length); styles.push(t); }
      return known.get(k);
    };
    const walk = (n, inSvg) => {
      if (n.nodeType === 3) { range.selectNodeContents(n); return inSvg ? n.data : { w: n.data, r: [...range.getClientRects()].map(box) }; }
      if (n.nodeType !== 1 || n.localName === 'script') return null;
      const a = {}, svg = inSvg || n.localName === 'svg';
      for (const x of n.attributes) a[x.name] = x.value;
      const o = { t: n.localName, a };
      if (!inSvg) {
        o.x = box(n.getBoundingClientRect());
        if (withStyle) {
          const cs = getComputedStyle(n);
          o.s = style(cs);
          for (const p of ['before', 'after']) { const c = getComputedStyle(n, '::' + p); if (c.content !== 'none' && c.content !== 'normal') { o[p] = style(c); o[p + 'Text'] = c.content; } }
          if (/auto|scroll|hidden/.test(cs.overflowX + cs.overflowY)) o.sc = [n.scrollLeft, n.scrollTop, n.scrollWidth, n.scrollHeight, n.clientWidth, n.clientHeight];
        }
        if (n.localName === 'input' || n.localName === 'select') o.v = n.value;
        if (n.matches(':hover')) o.hov = 1;
        if (n === document.activeElement && n !== document.body) o.foc = n.matches(':focus-visible') ? 2 : 1;
        if (n.disabled) o.dis = 1;
      }
      o.c = [...n.childNodes].map((c) => walk(c, svg)).filter((c) => c !== null);
      return o;
    };
    return { tree: walk(document.body, false), styles };
  }
  window.__knet = {
    fields: F,
    run: (code) => eval(code),
    // Everything a drawing came from, and what it became. The clock stands still meanwhile.
    see(withStyle) {
      const real = Date.now, t = real.call(Date);
      Date.now = () => t;
      try {
        if (!document.querySelector('#layer').firstChild) render();
        const answers = { state: D.state, history: D.history, conns: D.conns, settings: D.settings, servers: D.servers, free: D.free, rules: D.rules, addresses: D.addresses, events: D.events };
        for (const [k, v] of Object.entries(D.jobs)) answers['job.' + k] = v;
        for (const k of Object.keys(answers)) if (answers[k] === null || answers[k] === undefined) delete answers[k];
        return { w: innerWidth, h: innerHeight, now: t, answers, rates: D.rates, own: own(), root: document.documentElement.style.cssText, ...look(withStyle) };
      } finally { Date.now = real; }
    },
  };
})();
