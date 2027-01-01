# How the window draws itself

knet's window is drawn by knet, in Kryos. There is no browser and no browser engine in it. It was measured
against a web page that shows the same things; that page is in `design/web` for the tests only (see
[../design/README.md](../design/README.md)). `ui/app.css` is the one place where the look is written down,
and the window reads it: change a colour or a distance there, change a word or a button in the views.

The window talks to knet over the local API (see [architecture.md](architecture.md)).

## Processes

`knet.exe window <port> <code>` is a process of its own, started by knet (`frame.kry`, `wd_run`). It talks to
knet over the same local API as the page did (`POST /api/hello` with the one-time code gives the key,
every call carries `X-Knet-Key`). If the window breaks, the tunnel does not notice, and knet opens
it again (`main.kry`, "the window"; at most three times in a row, each within a minute of its start).

It opens with something in it: the first drawing is done before the window is shown. Where it stood, how
large it was and whether it filled the screen is kept in `<data>\window.txt`, a second after the last change and not
only at the end; a place that is no longer on any screen is moved by Windows, and one from a larger display is made to fit
this one. It cannot be made smaller than 720 x 380 (inside). A window manager may hide it by cloaking: then nothing is painted. While
it is minimized knet is asked every 10 seconds instead of every second.

One process, few threads: Windows' message loop has its own (`runtime/src/window.rs`, events are queued), so
Windows never calls the window hung because a page takes long; the window's thread does everything on the
screen; every flow (below) has a thread, but only one of them and the window's runs at any time; workers
talk to knet and show Windows' file dialog.

## Modules

All in `src/`. Functions share one flat namespace over the whole program, so every module has a prefix.

| file | prefix | what | in the page |
|---|---|---|---|
| `doc.kry` | `d_ ar_ doc_`, `el say put css bundle flag opt` | the tree of elements and words | dom.js |
| `store.kry` | `j* u* dj_ rate_` | knet's answers, own small state | `D` |
| `v_model.kry` | `m_` | what the numbers mean, in words | model.js |
| `v_parts.kry` | `p_` | icons, buttons, switches, rows | parts.js, the icons of dom.js |
| `v_chart.kry` | `ch_` | the traffic chart | chart.js |
| `v_free.kry` | `f_` | countries, the card about volunteers | free.js |
| `v_home.kry` | `h_` | Home | home.js |
| `v_pages.kry` | `pg_` | the other seven pages | pages.js |
| `v_app.kry` | `va_` | side bar, trial card, notices, toasts, command list, the whole page | app.js (drawing), palette.js |
| `look.kry` | `lk_` | reads app.css, gives every element its style | the browser |
| `lay.kry` | `ly_` | gives every element its box, every word its place | the browser |
| `gfx.kry` | `gt_ gx_` | text measuring and drawing with DirectWrite and Direct2D | the browser |
| `draw.kry` | `dr_` | paints the tree | the browser |
| `pane.kry` | `pn_` | the window: pointer, keyboard, focus, scrolling, typing, movement | the browser |
| `edit.kry` | `ed_` (`pn_` for what others call) | fields, choice lists, the right button's menu, selected words, clipboard | the browser |
| `ask.kry` | `ak_ fl_` | talks to knet on worker threads; flows | api.js |
| `act.kry` | `act_` | what each control does, polling | app.js (the rest) |
| `frame.kry` | `wd_` | the window as Windows knows it: opens, place, dark bar, settings | the browser |
| `runtime/src/window.rs` | `kryos_win_` | the real window's message loop, a call that can pass floats | |

Which module uses which: views use doc, store and each other in the order of the table. look uses doc.
lay uses doc, look and the `gt_` part of gfx. draw uses doc, look, lay, gfx. pane and edit use all of these
and act; act uses pane, edit and ask. main.kry calls `wd_run` and nothing else of them.

Tree, state, style, layout and drawing belong to one thread at a time: the window's, or the flow it let go on.

## The tree

Read the head and the comments of `src/doc.kry` and `src/store.kry` first; they are short.

    el("button.btn.pri", ["type", "button", "data-act", "go", "disabled", flag(busy)], [say("Go")])

- Attribute lists are name, value, name, value. `flag(yes)` gives an attribute without a value or none
  at all; `opt(yes, value)` gives this value or none.
- 0 in a list of kids is nothing. `bundle([..])` is several kids as one.
- `say(text)` is words. An empty text is nothing.
- `data-k` names a node among its brothers, as before.
- `css(n, "width", "120px")` is the element's own inline style.
- A new drawing begins with `doc_begin()`. The tree before it stays readable until the one after.

## Own state

By name, as text (`uset us uhas un uset_n uon uturn udel`). "Not there" is what was null or false.

    page  menu  sure  busy  tool  filter  q  find  add  renaming  was  why  closed
    sel            "station|laptop", "how", "program|chrome", "site|example.com", "conn|12"
    wide  gone  table  otherDns                       on or not there
    turning        "1" to on, "0" to off, not there: nothing under way
    hover          second under the pointer in the chart, 0 to 299
    hold           ids of the rows that stand still, with commas between; may be there and empty
    later.<what>  more.<key>  tested.<id>  undo.<kind>|<match> (empty: there was no rule)
    form.<field>   what is typed       err.<answer>   why it did not come
    pairError  installNote  loginError
    wayError  login      several lines (one per file; login: the names that wait for a password)
    chartW  chartH  liveRows      numbers
    trial          seconds left of the trial minute, not there: no trial
    now            seconds since 1970, only in tests: `m_now()` gives it instead of the clock

Answers (`dj`): `state history conns settings servers free rules addresses events`, `job.<tool>`.
`dj("free")` is 0 until it has come. Rates of connections: `rate_of(id)`, -1 not known.

## Views

One function in JavaScript becomes one function in Kryos with the same name in snake case behind the
prefix: `M.landName(D, code)` is `m_land_name(code)`, `connActions(D, c)` is `p_conn_actions(c)`. `D` is not
passed; it is the store. Where JavaScript gave null for "no text", Kryos gives "". Where null and "" mean
different things to a caller, say so at the function.

- Same elements, same classes, same attributes, same `data-act`, `data-arg`, `data-k`, same words. What a
  class or an attribute does is decided in app.css and act.kry, so none may go missing because it "looks
  unused".
- A view only reads. It changes nothing in the store and asks nobody.
- Every page function gives one node: `h_home()`, `pg_connections()`, `pg_addresses()`, `pg_servers()`,
  `pg_rules()`, `pg_tools()`, `pg_events()`, `pg_settings()`.
- Text from outside (names of programs, sites, networks, servers) can be anything, also invalid UTF-8 and
  60,000 bytes long. `contains`, `trim`, `to_lower`, `replace`, `split` end the program on invalid UTF-8
  ([kryos-notes.md](kryos-notes.md)). Lower case: only A to Z matter.
- Times of day the way Windows is set (24 hours or AM/PM). Numbers as the page wrote them.

Tested by `test/window/tree`: For every recorded state (below) the views must give the recorded tree.

## Measuring text (`gfx.kry`)

Lengths everywhere are whole numbers in 1/64 of a CSS pixel ("u"): 16 px is 1024. The same unit Chromium
lays out in. Colours are 0xRRGGBBAA.

    gt_open(font file)                       once; false: DirectWrite is not there
    gt_font(size, weight, spacing, tabular) -> font        size and letter spacing in u, tabular 0/1
    gt_up(font), gt_down(font)               ascent and descent, whole pixels as Chromium rounds them, in u
    gt_mid(font)                             half the x-height, for vertical-align: middle
    gt_zero(font)                            the width of "0", for ch
    gt_run(font, address, bytes) -> run      a measured text, kept as long as it is used
    gt_wide(run)                             its width, rounded up to u as Chromium does
    gt_count(run)                            clusters: what cannot be cut in between
    gt_at(run, i)                            byte offset where cluster i starts; i = count: the end
    gt_x(run, i)                             where it starts, in 1/1024 px; i = count: the full width
    gt_flag(run, i)                          1 white space, 2 a line may break after it, 4 new line

A run stays valid during the drawing it was asked in. Asking again for the same text is cheap.

## Drawing (`gfx.kry`)

Places and sizes on the screen are in 1/64 of a screen pixel ("v"), so nothing here knows of the scale.

    gx_into(window)                          draw into this window; without it: into a picture in memory
    gx_begin(w, h, dpi) -> bool              one drawing; false: Windows gives no surface now, try again later
    gx_clear fill round round_side ring dashes dot     boxes, round corners, borders
    gx_text(run, x, y, colour, stretch)      words, y is the baseline
    gx_path(address, bytes) -> shape         an icon's path, kept; gx_shape(.., true): the chart's points
    gx_move, gx_draw(shape, fill, line, wide, style), gx_plain      draws it, moved and scaled
    gx_clip .. gx_unclip, gx_fade .. gx_unfade      only inside this box; all of it lighter
    gx_end() -> bool                         false: the surface was lost (graphics driver), all is made anew
    gx_lost() -> bool                        the last drawing reached no display (switched off, desktop locked)
    gx_shows(g) -> bool                      would one reach it now?
    gx_bmp(out)                              the picture in memory, for tests

The graphics card draws when there is one; after three failures in a row Windows draws in software.

While the display is off Windows takes a drawing, says it went well and throws it away. Nobody tells the window when the
display is back, so a drawing that was lost is made again: the loop asks `gx_shows` three times a second as long as the last
one was. Without that a window opened by itself, say by an update at night, stays white until something on it changes.
A fraction for a Windows function is made with `gx_bits(value, down)`: a program from the quick build cannot
hand a fraction over ([kryos-notes.md](kryos-notes.md)).

## Style (`look.kry`)

    lk_load(text) -> count                   app.css, once; gives how many rules or values it could not read (0)
    lk_view(w, h, less_motion)               the size the media queries and vw, vh see (u); before the first drawing
    lk_all(root)                             every element from root down (ly_page calls it)
    lk_style(n) -> style                     computes N_STYLE of n alone; the parent's must be there
    lk_container(n, width)                   the elements inside the container n again (lay calls it)
    lk_part(n, which) -> style               ::before 1, ::after 2, ::placeholder 3, scrollbar thumb 4,
                                             the filled piece of a progress bar 5; 0: none
    lk_key(anim) -> record                   the @keyframes frame of S_ANIM: at +8, opacity +16, down +24 (u),
                                             down +32 (em), dash offset +40
    lk_len(v), ln(value, basis)              which kind a length is, and what it comes to
    lk_flush()                               forgets all styles kept

A style is a record of numbers, `read_i64(style + S_...)`; styles are shared between elements and kept
from one drawing to the next, so never write to one. An element has `N_STYLE`, `N_BEFORE` and `N_AFTER`
(styles, 0: no such part); words have their parent's style. Elements inside an svg have styles too.
The S_ names and what their numbers mean are the list at the top of look.kry. Beside those of CSS there are:
S_EM (font size in millionths of a px), S_LINE_F, S_VSHIFT (vertical-align as a length, up is positive),
S_CLIPPED (clip-path cuts all of it away: keeps its box, is not drawn), S_CONTAINER, S_DASH_GAP,
S_CONTENT_N, S_COUNTER_NEW, S_COUNTER_ADD, S_ANIM_LOOP, S_ANIM_BACK.

Colours are 0xRRGGBBAA. Lengths: a plain number is u (1/64 px). Percentages, calc(), min() and max() with a
percentage or a container width are not known yet: they are numbers from L_EXPR up, and `ln(value, basis)`
works them out. L_AUTO, L_NONE, L_NORMAL, L_MAX (max-content) are above those.

Pseudo states come from the node: N_FLAGS 1 hover, 2 focus-visible, 4 focus, 8 focus-within, 16 pressed;
`:disabled` from the attribute.

What app.css uses works as in Chromium. A property or a selector app.css does not use is not built.

## Layout (`lay.kry`)

    ly_page(root, w, h)                      style and boxes for the whole tree in a window of w x h (u)
    ly_bars(u)                               width of a scrollbar that comes when needed: 640 at the start; 0 for the
                                             recordings with hidden ones. A stable gutter is 10 px either way.

It asks gfx for text widths, so gt_open must have been called. Afterwards every element has, from the node:

    L_X L_Y          border box, from the corner of the parent element's border box, scrolling left out
    L_W L_H          border box size
    L_CX L_CY L_CW L_CH   the inside where content scrolls: padding box without the scrollbar
                     (input and select: inside border and padding)
    L_SW L_SH        size of what is in it (scrollWidth, scrollHeight)
    L_LINES          0, or the pieces that lie directly in this block
    L_SKIP           1: not drawn (display none, clipped away). visibility: hidden keeps its box: look at S_VISIBLE
    L_BEFORE L_AFTER 0, or ::before / ::after as a small box of its own (N_KIND 1, N_PARENT the element,
                     N_STYLE the part's style, L_ fields and L_LINES like an element's)

A piece: LN_NEXT, LN_NODE (the words, or the element for an inline-block, inline-flex or svg box on the line),
LN_FROM, LN_TO (bytes of the words), LN_X, LN_Y (baseline), LN_W, LN_FONT, LN_DOTS (1: "…" follows), LN_TOP,
LN_H (the line's box, for selecting). x and y from the border box of the block.

`text-wrap: pretty` as Edge does it: a word alone on the last line gets company, unless it fills a third of the line.
An inline element's L_X L_Y L_W L_H is the box around its part on its first line. An svg has its own box only;
the painter draws what is inside. Input and select: the box; the text in it is the painter's.
`position: sticky` is laid out like static. Transforms (S_MOVE_X, S_MOVE_Y, S_SCALE_X) are not in the boxes.

Tested by `test/window/box`: For every recorded state the recorded tree goes through look and lay, and every
computed style, box and line of text is compared with what Edge had.

## Painting (`draw.kry`)

    dr_page(root, w, h, dpi, now) -> n       paints the tree. 0: done; 1: done, and something breathes or turns;
                                             2: something is on its way; -1: Windows lost it, paint again
    dr_hit(x, y) -> node                     what lies there (+1: its scrollbar)
    dr_field_x(n, run, address, at)          where a character of a field stands, for the caret

Greyscale smoothed text, boxes snapped to whole screen pixels. All sizes in CSS pixels, times the display's
scale. Order as in CSS: a box, then what flows with the words (`kbd`, `code`), the words, the other
elements, `::after`; then what is positioned, see-through or moving, by z-index; outlines last.
While it paints it notes where every element lies; the pointer finds elements with that, so what is covered or
cut off cannot be clicked.

What lasts of an element from one drawing to the next is a record (`R_` in draw.kry), kept in pane.kry under
N_KEY and reached from `N_NOW` (0: none): how far it is scrolled, colours and places that are on their way,
what is typed, where the caret and the selection stand, the steps undo and redo go to. `d_identify(root, 0)`
is called on every new tree and gives the same thing the same N_KEY. N_FLAGS (hover 1, focus-visible 2, focus 4,
focus-within 8, pressed 16) come from pane.kry too.

## The window's own work (`pane.kry`, `edit.kry`)

    pn_begin(folder of ui) -> bool           reads app.css and the font; false: damaged
    pn_loop(other)                           runs until the window is closed; `other` gets events it does not know
    pn_event(e)                              one event of `runtime/src/window.rs`; the drive program calls it too
    pn_render()                              the state changed: the page is made anew before the next painting
    pn_tree() -> root                        the tree as it is now, made anew if it is stale
    pn_focus(n, how, scroll) pn_blur() pn_focused() pn_who()
    pn_into_view(n, nearest)  pn_scroll(n, y)
    pn_value(n) -> str  pn_give(n, text)     what is typed
    pn_marks()  pn_copy(text) -> bool        the selected words; the clipboard

A node belongs to one tree. Whatever can make a new one (any click, any flow) is followed by looking the node up
again by its key (`pn_node`). `pn_place(n)` and `pn_rect(n)` say where it is on the screen now.
What depends on how much room the page has is found after the first layout and makes a second one (`pn_measure`): the chart,
the rows beside it, and an open list of the start page. That one ends where the window does; when it does not fit under its
button and there is more room above, it opens upwards (`--room`, `--mtop`, `--mbottom` on the root, read by `.menu`).
A tree that was only just made has no styles and no boxes yet. Whoever measures something (where a letter stands,
how far the caret may go) calls `pn_fresh()` first, or `pn_laid(n)`, which also looks the node up again. Hiding a hint
or letting go of a list makes the page anew, so do that before, not after.

What Windows or a browser would do by itself, and is done here: Tab and Shift+Tab, Enter and Space on buttons,
fields with caret, selection, double and triple click, words by Ctrl, clipboard, undo and redo, numbers by
arrow keys; choice lists (`ed_list_of`) and the right button's menu (`ed_menu_for`) drawn over the page; selecting
words on the page with the mouse and Ctrl+A; the wheel with Windows' own settings, scrollbars, page keys; hints
from `title`; files dropped on the page; "less movement" and the size of double clicks from Windows' settings.
Two clicks are one double click by when they were made (Windows' time of the message), not by when there was time for
them: a busy computer handles them seconds later. Another program can have the clipboard: a copy waits a second for it.
Ctrl together with Alt is AltGr, a letter and no shortcut. A list opened by a key under a resting pointer keeps its marked
line until the pointer moves. While Windows' file dialog is open nothing asks for another one. Events that wait are put
together (`runtime/src/window.rs`): moves of the pointer, sizes, places, and turns of the wheel are added up, whole notches apart
from fine ones, so a slow page is not left behind.

## What a control does (`act.kry`) and flows (`ask.kry`)

A control says what it does with `data-act` and `data-arg`, a field with `data-in`, `data-change`, a form
with `data-submit`; act.kry does it. The keys are listed in [using.md](using.md). What a field with `data-change` says goes to knet
one after the other, the newest last (`act_say`); until that is answered, and while something else is typed in it, the
field keeps its text.

Work that has to wait is a flow, written from top to bottom. `fl_go("land", "FR")` starts one and comes back at
its first wait; inside it `ak_call("POST", "keep", "{}", 0)` asks knet and waits for the answer, `fl_sleep(400)` waits
for time, `ak_files()` for the file dialog. Only one thing runs at any time (whoever lets a flow go on waits until
it waits again), so tree, state and drawing need no locks. A ticket (`Q_`) is what a worker does meanwhile. After
every wait the page may be a new one.

## Tests

`test/window/ref/record.py` plays the old page in hidden Edge against `design/mock.mjs` and keeps what it was: about
2,500 states in `test/window/ref/out/*.json`, and 510 of them with a picture, at 100, 125, 150 and 200 percent,
in `test/window/ref/pics` (`--pictures`). Made on demand, not in git; `--if-needed` makes them only when the page, the
practice knet, app.css, the font or `see.js` have changed (`stamp.txt`). `--only home-free` makes a few.

    { name, w, h, now (ms),
      answers: { state: {..}, conns: {..}, .. , "job.leaks": {..} }, rates: { id: bytes per second },
      own: { page: "home", .. }                      own state by the names above, all text
      root: "--room: 330px; .."                      what the page told its open list
      styles: [ [..], .. ], tree: { t: "body", a: {attributes}, x: [left, top, width, height], s: number in styles,
        before, after: number in styles, beforeText, afterText, sc: [scrollLeft, scrollTop, scrollWidth, scrollHeight,
        clientWidth, clientHeight], v: value of a field, hov: 1, foc: 1 focus 2 focus-visible, dis: 1,
        c: [ kids; words are { w: text, r: [[left, top, width, height] per line] } ] } }

The fields of a style are the list `F` in `see.js`. A field's `value` is the attribute `data-v` there.

| | what is compared |
|---|---|
| `test/window/base` | the tree and the store by themselves |
| `test/window/text` | widths of 3,500 texts with Edge's, to 1/10 px |
| `test/window/tree` | the views give the recorded tree, for every state |
| `test/window/box` | the recorded tree through look and lay: every style, every box, every line, to 1 px |
| `test/window/draw` | the pictures: no area of 12 x 12 pixels may differ by more than 26 of 255, no word may have less than about half or more than 1.6 times the ink, nothing may be there in only one of them. Not compared: the turning ring, a list's own arrow, a focused field's selection |

A fault of the draw test keeps a picture `out/<name>.png` (Edge, knet, the difference); `python view.py <name> l t r b` cuts a
piece out of it.

What the window does is tested with `test/window/pane`: the same program with lines of JSON in place of
mouse, keyboard and screen (`drive.exe`; what each line does is in `test/window/pane/src/drive.kry`). `test/window/page/knetpage.py` puts the
part of Playwright on top that the tests of the page use, so `test/ui/test_ui.py` runs against the window as it did against
the page (`KNET_PAGE=edge`: against the page still), and `test/app/page_test.py` against the program itself. The real
window, with Windows' own mouse and keyboard messages, is in `test/app/window_test.py`, on a desktop nobody sees
(`desk.py`), and in the test Windows (`test/winvm`).

What a browser did by itself and the window does now has its own tests, `test/window/own/own.py [part of a name ...]`: lists,
menus, hints, caret, selected words, clipboard, scrolling, dropped files, clicks, slow answers, at six sizes from 720 x 400
to 1440 x 900 and scales from 100 to 200 percent. One of them (`anything`) does what nobody would think of, by chance
(`KNET_SEED`: another chance). After every step of all these tests the drive program looks whether each box on the page was
laid out in this drawing (`check`), and now and then it lets all styles be made anew (`flush`): both find memory that
was used too long, which otherwise is a crash once in a while.
