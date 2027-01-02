# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Northtek
"""Draws the pictures of README.md into assets/: the banner, what was checked, what is in the
box, how a connection goes, the download button and the picture for links to the repository.

    python design/readme/make.py            all of them
    python design/readme/make.py banner     those whose name starts so

Each picture is a small web page, drawn by Microsoft Edge without a window (the Python package
playwright, as the tests use it) and kept as a PNG twice as fine as it is shown. The fonts are
the ones Windows brings: Bahnschrift, Segoe UI, Cascadia Mono. The numbers in "checked" are
those of the release named in it: change them here when a later release is tested.
"""
import asyncio, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
OUT = os.path.join(ROOT, "assets")

LOCK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linejoin="round" stroke-linecap="round"><path d="M5.5 11h13v9.5h-13zM8.8 11V8a3.2 3.2 0 0 1 6.4 0v3"/></svg>'
TICK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12.5l5.2 5.5L20 6.5"/></svg>'
ARROW = '<svg viewBox="0 0 48 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12h42M36 5l8 7-8 7"/></svg>'
DOWN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v11M7 11l5 5 5-5M5 20h14"/></svg>'

CSS = """
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { background: transparent; }
body { padding: 0; font-family: "Segoe UI", system-ui, sans-serif; color: #1c1e21; -webkit-font-smoothing: antialiased; }
.ticket { --s: 9px; position: relative; background: #efe8db; padding: 46px 64px 40px;
  -webkit-mask: conic-gradient(from 135deg at top, #0000, #000 1deg 89deg, #0000 90deg) top / calc(2 * var(--s)) 51% repeat-x,
                conic-gradient(from -45deg at bottom, #0000, #000 1deg 89deg, #0000 90deg) bottom / calc(2 * var(--s)) 51% repeat-x;
          mask: conic-gradient(from 135deg at top, #0000, #000 1deg 89deg, #0000 90deg) top / calc(2 * var(--s)) 51% repeat-x,
                conic-gradient(from -45deg at bottom, #0000, #000 1deg 89deg, #0000 90deg) bottom / calc(2 * var(--s)) 51% repeat-x; }
.display { font-family: Bahnschrift, "DIN Alternate", "Segoe UI", sans-serif; font-stretch: 75%; font-weight: 700; letter-spacing: -.01em; }
.mono { font-family: "Cascadia Mono", Consolas, monospace; font-variant-ligatures: none; }
.rule { border-top: 2px dashed #b5ac9b; }
.accent { color: #0a5db0; }
.mute { color: #4b4740; }
svg { display: block; }
"""


def page(width, body, more=""):
    return "<!doctype html><meta charset=utf-8><style>%s%s</style><body><div class=ticket id=shot style='width:%dpx'>%s</div>" % (CSS, more, width, body)


def banner(phone):
    if phone:
        more = """.word { font-size: 104px; line-height: 1; display: flex; align-items: center; gap: 14px; } .word svg { width: 84px; height: 84px; }
        .say { font-size: 31px; line-height: 1.32; margin-top: 44px; } .big { font-size: 40px; line-height: 1.15; margin-top: 12px; font-weight: 700; }
        .rule { margin-top: 38px; } .foot { font-size: 18px; line-height: 1.7; margin-top: 16px; } .ticket { padding: 44px 34px 34px; }"""
        body = """<div class="word display">%s<span>knet</span></div>
        <p class=say>See what your programs connect to, and decide which way each connection goes.</p>
        <p class="big display accent">One window. No account.</p>
        <div class=rule></div>
        <p class="foot mono mute">in it: VPN / rules / tracker blocking / network tools<br>runs on: Windows 10 / 11</p>""" % LOCK
        return page(640, body, more)
    more = """.word { font-size: 150px; line-height: 1; display: flex; align-items: center; gap: 20px; } .word svg { width: 120px; height: 120px; }
    .say { font-size: 40px; line-height: 1.3; margin-top: 58px; } .big { font-size: 56px; line-height: 1.15; margin-top: 10px; font-weight: 700; }
    .rule { margin-top: 34px; } .foot { display: flex; justify-content: space-between; font-size: 21px; margin-top: 16px; }"""
    body = """<div class="word display">%s<span>knet</span></div>
    <p class=say>See what your programs connect to,<br>and decide which way each connection goes.</p>
    <p class="big display accent">One window. No account.</p>
    <div class=rule></div>
    <div class="foot mono mute"><span>in it: VPN / rules / tracker blocking / network tools</span><span>runs on: Windows 10 / 11</span></div>""" % LOCK
    return page(1200, body, more)


CHECKED = [
    ("test suites passed on the build you download", "51 of 51"),
    ("checks in a test Windows, as administrator: kill switch, service, restart, uninstall", "221 of 223"),
    ("known holes in the 175 libraries inside, asked at osv.dev", "0"),
    ("accounts, payments, statistics sent home", "0"),
]


def checked(phone):
    rows = "".join('<div class=row><span class="tick accent">%s</span><p>%s</p><b class=display>%s</b></div>' % (TICK, what, n) for what, n in CHECKED)
    if phone:
        more = """.head { font-size: 19px; font-weight: 700; letter-spacing: .04em; } .rule { margin-top: 18px; }
        .row { display: grid; grid-template-columns: 34px 1fr; column-gap: 14px; padding: 24px 0 22px; border-bottom: 2px dotted #c3baa9; } .row:last-of-type { border-bottom: 0; }
        .tick svg { width: 32px; height: 32px; margin-top: 4px; } .row p { font-size: 26px; line-height: 1.3; } .row b { grid-column: 2; font-size: 62px; line-height: 1.1; margin-top: 8px; }
        .foot { font-size: 17px; margin-top: 16px; line-height: 1.6; } .ticket { padding: 40px 34px 32px; }"""
        body = """<div class="head mono">CHECKED, NOT CLAIMED</div><div class=rule></div>%s<div class=rule style="margin-top:0"></div>
        <p class="foot mono mute">knet 1.0.3<br>the tests are in the repository: python -u test/one.py --all</p>""" % rows
        return page(640, body, more)
    more = """.head { display: flex; justify-content: space-between; font-size: 21px; } .head b { font-weight: 700; letter-spacing: .04em; } .rule { margin-top: 20px; }
    .row { display: grid; grid-template-columns: 44px 1fr auto; column-gap: 24px; align-items: center; padding: 26px 0; border-bottom: 2px dotted #c3baa9; } .row:last-of-type { border-bottom: 0; }
    .tick svg { width: 40px; height: 40px; } .row p { font-size: 30px; line-height: 1.3; max-width: 640px; } .row b { font-size: 76px; line-height: 1; white-space: nowrap; }
    .foot { display: flex; justify-content: space-between; font-size: 20px; margin-top: 18px; }"""
    body = """<div class="head mono"><b>CHECKED, NOT CLAIMED</b><span class=mute>knet 1.0.3</span></div><div class=rule></div>%s<div class=rule style="margin-top:0"></div>
    <div class="foot mono mute"><span>the tests are in the repository: python -u test/one.py --all</span></div>""" % rows
    return page(1200, body, more)


BOX = [
    ("SEE", "Connections, live", "Which program talks to which site, how much, and by which way."),
    ("STEER", "A rule for each program and site", "Through the tunnel, straight from home, or not at all."),
    ("TUNNEL", "Three kinds of server", "Free ones, the files of a VPN service, or a server of your own."),
    ("SHIELD", "Protection built in", "A kill switch, a list of trackers to block, and a check for leaks."),
    ("CHECK", "Eight network tools", "Speed, devices on your Wi-Fi, open ports, names, trace, ping."),
    ("OWN", "Yours, not a service", "No account, no statistics, and source you can read and build."),
]


def box(phone):
    cells = "".join('<div class=cell><div class="tag mono accent">%s</div><h3 class=display>%s</h3><p class=mute>%s</p></div>' % c for c in BOX)
    if phone:
        more = """.head { font-size: 19px; font-weight: 700; letter-spacing: .04em; } .rule { margin-top: 18px; }
        .cell { padding: 22px 0 20px; border-bottom: 2px dotted #c3baa9; } .cell:last-child { border-bottom: 0; } .tag { font-size: 17px; font-weight: 700; letter-spacing: .08em; }
        h3 { font-size: 36px; line-height: 1.12; margin-top: 6px; } .cell p { font-size: 23px; line-height: 1.35; margin-top: 6px; } .ticket { padding: 40px 34px 26px; }"""
        return page(640, '<div class="head mono">IN THE BOX</div><div class=rule></div>%s' % cells, more)
    more = """.head { display: flex; justify-content: space-between; font-size: 21px; } .head b { font-weight: 700; letter-spacing: .04em; } .rule { margin-top: 20px; }
    .grid { display: grid; grid-template-columns: repeat(3, 1fr); column-gap: 44px; } .cell { padding: 30px 0 26px; } .cell:nth-child(-n+3) { border-bottom: 2px dotted #c3baa9; }
    .tag { font-size: 18px; font-weight: 700; letter-spacing: .08em; } h3 { font-size: 38px; line-height: 1.1; margin-top: 8px; } .cell p { font-size: 22px; line-height: 1.36; margin-top: 8px; }"""
    body = '<div class="head mono"><b>IN THE BOX</b><span class=mute>one program, six jobs</span></div><div class=rule></div><div class=grid>%s</div>' % cells
    return page(1200, body, more)


WAYS = [
    ("Tunnel", "encrypted, to a server", "The site sees the server."),
    ("Direct", "from your home connection", "The site sees your home address."),
    ("Block", "it goes nowhere", "Nothing leaves the PC."),
]


def way(phone):
    outs = "".join('<div class=out><h3 class=display>%s</h3><p class="mono mute">%s</p><p>%s</p></div>' % w for w in WAYS)
    if phone:
        more = """.head { font-size: 19px; font-weight: 700; letter-spacing: .04em; } .rule { margin-top: 18px; }
        .step { padding: 22px 0 6px; } .step h3 { font-size: 38px; line-height: 1.1; } .step p { font-size: 23px; line-height: 1.35; margin-top: 4px; }
        .then { font-size: 18px; margin: 14px 0 2px; } .out { padding: 16px 0 14px 22px; border-left: 4px solid #0a5db0; margin-top: 14px; }
        .out h3 { font-size: 34px; line-height: 1.1; } .out p { font-size: 21px; line-height: 1.35; margin-top: 3px; } .out p.mono { font-size: 17px; } .ticket { padding: 40px 34px 34px; }"""
        body = """<div class="head mono">HOW A CONNECTION GOES</div><div class=rule></div>
        <div class=step><h3 class=display>A program on your PC</h3><p class=mute>asks for a site.</p></div>
        <div class=step><h3 class="display accent">knet looks at your rules</h3><p class=mute>A rule for the program wins, then one for the site. No rule: through the tunnel.</p></div>
        <p class="then mono mute">and sends it one of three ways:</p>%s""" % outs
        return page(640, body, more)
    more = """.head { display: flex; justify-content: space-between; font-size: 21px; } .head b { font-weight: 700; letter-spacing: .04em; } .rule { margin-top: 20px; }
    .flow { display: grid; grid-template-columns: 226px 58px 286px 58px 1fr; align-items: center; margin-top: 34px; }
    .step h3 { font-size: 38px; line-height: 1.1; } .step p { font-size: 21px; line-height: 1.36; margin-top: 8px; } .arrow svg { width: 56px; height: 28px; margin: 0 auto; color: #4b4740; }
    .outs { display: grid; row-gap: 12px; } .out { display: grid; grid-template-columns: 124px 1fr; column-gap: 16px; align-items: baseline; padding: 12px 0 12px 20px; border-left: 4px solid #0a5db0; }
    .out h3 { font-size: 34px; line-height: 1; } .out p { font-size: 20px; line-height: 1.3; } .out p.mono { font-size: 17px; } .out p:last-child { grid-column: 2; }
    .foot { font-size: 20px; margin-top: 30px; }"""
    body = """<div class="head mono"><b>HOW A CONNECTION GOES</b><span class=mute>your rules decide, one connection at a time</span></div><div class=rule></div>
    <div class=flow>
      <div class=step><h3 class=display>A program on your PC</h3><p class=mute>asks for a site.</p></div>
      <div class=arrow>%s</div>
      <div class=step><h3 class="display accent">knet looks at your rules</h3><p class=mute>A rule for the program wins, then one for the site. No rule: through the tunnel.</p></div>
      <div class=arrow>%s</div>
      <div class=outs>%s</div>
    </div>
    <div class=rule style="margin-top:34px"></div>
    <p class="foot mono mute">and the Connections page shows which way each one went</p>""" % (ARROW, ARROW, outs)
    return page(1200, body, more)


def button():
    more = """.ticket { padding: 0; background: #0a5db0; -webkit-mask: none; mask: none; border-radius: 12px; display: flex; align-items: center; justify-content: center; gap: 14px; height: 96px; color: #fff; }
    .ticket svg { width: 38px; height: 38px; } .ticket span { font-size: 44px; font-weight: 700; padding-top: 4px; }"""
    return page(360, '%s<span class=display>Download</span>' % DOWN, more)


def social():
    more = """.ticket { height: 640px; padding: 70px 84px; -webkit-mask: none; mask: none; }
    .word { font-size: 170px; line-height: 1; display: flex; align-items: center; gap: 22px; } .word svg { width: 136px; height: 136px; }
    .say { font-size: 46px; line-height: 1.3; margin-top: 64px; } .big { font-size: 64px; line-height: 1.15; margin-top: 12px; font-weight: 700; }
    .foot { position: absolute; left: 84px; right: 84px; bottom: 56px; display: flex; justify-content: space-between; font-size: 23px; padding-top: 18px; border-top: 2px dashed #b5ac9b; }"""
    body = """<div class="word display">%s<span>knet</span></div>
    <p class=say>See what your programs connect to,<br>and decide which way each connection goes.</p>
    <p class="big display accent">One window. No account.</p>
    <div class="foot mono mute"><span>VPN / rules / tracker blocking / network tools</span><span>open source, for Windows</span></div>""" % LOCK
    return page(1280, body, more)


PICTURES = [
    ("banner", lambda: banner(False), 2), ("banner-phone", lambda: banner(True), 2),
    ("checked", lambda: checked(False), 2), ("checked-phone", lambda: checked(True), 2),
    ("box", lambda: box(False), 2), ("box-phone", lambda: box(True), 2),
    ("way", lambda: way(False), 2), ("way-phone", lambda: way(True), 2),
    ("download", button, 2), ("social-preview", social, 1),
]


async def main(wanted):
    from playwright.async_api import async_playwright
    os.makedirs(OUT, exist_ok=True)
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(channel="msedge", headless=True)
        for name, make, scale in PICTURES:
            if wanted and not any(name.startswith(w) for w in wanted):
                continue
            context = await browser.new_context(viewport={"width": 1400, "height": 1200}, device_scale_factor=scale)
            p = await context.new_page()
            await p.set_content(make())
            await p.wait_for_timeout(150)
            box_ = await p.locator("#shot").bounding_box()
            await p.locator("#shot").screenshot(path=os.path.join(OUT, name + ".png"), omit_background=True)
            print("%-16s %d x %d" % (name, round(box_["width"]), round(box_["height"])), flush=True)
            await context.close()
        await browser.close()


asyncio.run(main(sys.argv[1:]))
