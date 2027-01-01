# The design folder

These files are for tests. They are not part of the program or the download.

- `web/` is a web page that shows what knet's window shows. knet's own window draws the same things itself
  and is measured against this page: `test/window/ref/record.py` plays it in a hidden Edge and records every
  element, style and box. The tests in `test/window/` compare the window with those recordings. The comments
  at the top of the view modules in `src/` name the page file each one follows.
- `mock.mjs` is a stand-in for `knet.exe`. It plays the local API with made-up data, in many scenarios, and
  serves the page from `web/` with `ui/app.css` and the font in `ui/`. The window tests in `test/ui/` and
  `test/window/` and the API test `test/app/api_test.py` use it.

To look at the page, with Node installed:

    node design/mock.mjs --scenario on

Open the printed address. For another scenario add `?scenario=name` before the `#`. The names are the list
`SCENARIOS` in `mock.mjs`.

When you change what the window shows, change the page and the stand-in too, or the comparison fails. The
look is in `ui/app.css`, which both read. How the window is built: [../docs/window.md](../docs/window.md).
