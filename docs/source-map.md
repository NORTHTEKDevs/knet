# Source map

One line for every file of the program. Related: [architecture.md](architecture.md).

All modules share one flat namespace, so every function name starts with its module's prefix. `mem.kry` is
the exception (`get8`, `put16`, `g_get`, `lock_new`, `text_get`, `hex_of`, `mem_copy`). Module-level names
follow the same rule in capitals (`PROXY_G_PORT`).

## src/: start, switch and settings

| File | Prefix | What it is for |
| --- | --- | --- |
| `main.kry` | `app_` | commands, start-up, tray icon, the window's process |
| `core.kry` | `core_` | the switch: on, off, modes, status, watching |
| `api.kry` | `api_` | what the window can ask and order (also `way_kind`, `way_lines`) |
| `http.kry` | `http_` | the local API's transport: HTTP on 127.0.0.1 behind a key |
| `config.kry` | `cfg_` | settings, servers and rules, kept in `config.json` |
| `comfort.kry` | `comfort_` | pause, turning on by itself, the status file, asking for a new version when it is due |
| `update.kry` | `update_` | whether a later knet is there: GitHub's answer, when to ask, what to say |
| `about.kry` | `about_` | the version, where knet lives, what it calls itself |
| `nets.kry` | `nets_` | which network this is, the known ones |

## src/: traffic

| File | Prefix | What it is for |
| --- | --- | --- |
| `proxy.kry` | `proxy_` | SOCKS5 and HTTP proxy on one port |
| `flow.kry` | `flow_` | one connection from a program to a site |
| `rules.kry` | `rule_`, `trackers_` | program and site rules, tracker list |
| `stats.kry` | `stats_`, `event_` | live connection table, rates, events |
| `pool.kry` | `pool_` | ready connections to your own server |
| `exit.kry` | `exit_` | made-up source addresses and when they change |
| `wire.kry` | `wire_`, `pair_` | the server protocol and the pairing code |
| `server.kry` | `server_` | the tunnel server, for Linux and for the practice server |
| `free.kry` | `free_` | the free server lists and which one to use |
| `way.kry` | `way_` | the main program's side of the tunnel process |
| `tunnel.kry` | `tun_` | the `knet tunnel` process |
| `inner.kry` | `inner_` | the inner link to the tunnel process, asking side |
| `wg.kry` | `wg_` | WireGuard and the `.conf` reader |
| `ovpn.kry` | `ovpn_`, `ov_` | OpenVPN and the `.ovpn` reader |
| `far.kry` | `far_` | TCP and UDP for connections inside a tunnel |
| `dns.kry` | `dns_` | DNS messages, learned names, cache |
| `nslook.kry` | `nslook_` | lookups at chosen name servers |
| `web.kry` | `web_` | small web client for knet's own requests |
| `tools.kry` | `tools_` | leak, speed, device, port, DNS, ping and trace tools |

## src/: mode "everything"

| File | Prefix | What it is for |
| --- | --- | --- |
| `link.kry` | `link_` | the main program's side of helper and packet process; DNS through the tunnel |
| `around.kry` | `around_` | ways around the knet adapter |
| `helper.kry` | `helper_` | the part with administrator rights |
| `service.kry` | `service_` | that part as a Windows service |
| `guard.kry` | `guard_` | the kill switch (Windows Filtering Platform) |
| `netcfg.kry` | `net_` | addresses, routes and DNS; the dry run |
| `wintun.kry` | `wintun_` | the Wintun adapter |
| `pump.kry` | `pump_` | the packet process |
| `dev.kry` | `dev_` | packet source: Wintun, or UDP for tests |
| `stack.kry` | `stack_` | TCP and UDP for the adapter's packets |

## src/: shared

| File | Prefix | What it is for |
| --- | --- | --- |
| `mem.kry` | none | raw memory, locks, shared slots |
| `addr.kry` | `addr_`, `host_` | 16-byte addresses and host names |
| `json.kry` | `json_` | JSON writer and strict reader |
| `win.kry` | `win_` | Windows helpers: registry, secrets, processes, proxy setting, tray |

## src/: the window

See [window.md](window.md).

| File | Prefix | What it is for |
| --- | --- | --- |
| `frame.kry` | `wd_` | the window as Windows knows it |
| `doc.kry` | `d_`, `ar_`, `doc_`, `el`, `say`, `put`, `css` | the tree of elements and words |
| `store.kry` | `j*`, `u*`, `dj_`, `rate_` | knet's answers and the window's own state |
| `v_model.kry` | `m_` | numbers and states in words |
| `v_parts.kry` | `p_` | icons, buttons, switches, rows |
| `v_chart.kry` | `ch_` | the traffic chart |
| `v_free.kry` | `f_` | countries and the free server cards |
| `v_home.kry` | `h_` | Home |
| `v_pages.kry` | `pg_` | the other pages |
| `v_app.kry` | `va_` | side bar, cards, toasts, command list |
| `look.kry` | `lk_` | reads `app.css`, styles every element |
| `lay.kry` | `ly_` | layout |
| `gfx.kry` | `gt_`, `gx_` | text and drawing with DirectWrite and Direct2D |
| `draw.kry` | `dr_` | paints the tree, finds what is under the pointer |
| `pane.kry` | `pn_` | pointer, keyboard, focus, scrolling |
| `edit.kry` | `ed_`, `pn_` | fields, lists, menus, selection, clipboard |
| `ask.kry` | `ak_`, `fl_` | talks to knet; flows that wait |
| `act.kry` | `act_` | what each control and key does |

## runtime/

| File | What it is for |
| --- | --- |
| `README.md` | what differs from Kryos 1.4.1 and how to build it |
| `kryos-1.4.1.patch` | every change to the Kryos runtime |
| `window.rs` | the window's message loop, and calls that pass fractions (`kryos_win_*`) |
| `service.rs` | Windows service callbacks (`kryos_service_*`) |
| `wg.rs` | WireGuard's ciphers and hashes (`kryos_wg_*`) |
| `ovpn.rs` | OpenVPN ciphers and a TLS client without a socket (`kryos_tlsmem_*` and others) |

## linux/

| File | What it is for |
| --- | --- |
| `build.sh` | builds the static Linux server on Windows |
| `llvm-windows.sh` | optimised build of the Windows program with zig's clang |
| `zigshim.rs` | stands in for the compiler tools, passing on to zig |
| `install.sh`, `uninstall.sh` | install and remove the server on Debian or Ubuntu |
| `server/build.sh` | puts the modules next to `main.kry` and builds the server |
| `server/kryos.toml`, `server/src/main.kry` | the Linux program: `setup` and `server` only |
| `vm/fetch.py` | downloads QEMU, Debian and zig and checks their hashes |
| `vm/vm.py`, `up.sh`, `down.sh`, `run.sh`, `put.sh` | the Linux test machine |
| `vm/netns.sh` | a small internet around the server inside it |
| `test/install-test.sh`, `pick-test.sh`, `ask.py` | server install tests, run inside Linux |

## pack/

| File | What it is for |
| --- | --- |
| `Install knet.cmd`, `Uninstall knet.cmd` | double-click entry points |
| `setup.ps1` | installs, updates and removes knet |
| `README.txt` | the text that ships with the download |
| `windows.py` | icon, manifest, version information, no console |
| `crt.sh` | links Microsoft's C++ runtime into the program |
| `names.py` | takes the build account's name out of the program |
| `needs.py` | fails when the program needs a DLL a fresh Windows lacks |
| `licences.py`, `licences.txt` | licences of the parts inside knet |
| `spdx.py` | adds and checks the licence and copyright lines at the top of source files |
| `OFL.txt`, `musl-COPYRIGHT`, `zig-LICENSE` | licences of the font, musl and zig |

## design/

See [../design/README.md](../design/README.md).

| File | What it is for |
| --- | --- |
| `mock.mjs` | a stand-in for knet's local API, for tests |
| `web/index.html`, `web/*.js`, `web/icon.svg` | the web page the window is measured against |
| `web/fonts/` | the extended font of that page and its licence |

## test/

See [../test/README.md](../test/README.md).

| Folder or file | What it tests or does |
| --- | --- |
| `one.py`, `one.sh` | runs the suites |
| `requirements.txt` | the Python packages the tests need |
| `beside.py`, `common/` | ports and turns shared by tests; a test copy of `addr.kry` |
| `app/` | the whole program against stand-ins |
| `e2e/` | the whole chain to real sites, without administrator rights |
| `far/` | `far.kry` |
| `free/` | free server lists |
| `http/`, `json/`, `win/`, `mem/` | those modules |
| `natives/` | the runtime functions for memory, sockets, TLS and messages, called once |
| `install/` | installer and uninstaller |
| `link/` | helper and packet process |
| `live/` | real servers and real administrator rights, run by hand |
| `logic-rules/`, `logic-stats/`, `logic-wire/` | rules and DNS; the live table; addresses and protocol |
| `ovpn/`, `wg/`, `vpnd/` | OpenVPN, WireGuard, and test VPN servers |
| `proxy/` | the local proxy |
| `server/` | the tunnel server |
| `service/` | the helper as a service |
| `stack/` | the packet stack |
| `tools/` | the network tools |
| `tunnel/` | the tunnel process |
| `ui/` | the window against the stand-in server |
| `window/` | the window's parts, compared with the web page |
| `winnet/` | adapter, routes, filters and helper as dry runs |
| `winvm/` | administrator parts in a Windows virtual machine |
