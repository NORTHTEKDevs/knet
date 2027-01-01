# Tests

One command runs them. Build knet first (see [docs/building.md](../docs/building.md)).

```
python -u test/one.py                  the default set
python -u test/one.py --all            everything
python -u test/one.py --only far,ovpn  some suites
python -u test/one.py --skip app       all but these
python -u test/one.py --list           the suites, what each needs, rough minutes
```

`sh test/one.sh` does the same. Other options: `--no-build` builds nothing first and uses what is
there, `--skip "server t_soak"` leaves out one test of the `server` suite, `--beside N` says how many suites may run at once, `--hot N` waits while an NVIDIA graphics
processor is hotter than N degrees.

The default set needs no administrator, no virtual machine and no packaged program, and its tests
reach no server on the internet. The first run does need the internet once: cargo downloads the
Rust packages the test programs are made of.

The very first run is the heaviest: the suites build their Rust helper programs while others are
already running. On a PC with few cores the suites that measure time (`stack`, `tunnel`, `http`) can
fail then. Run them once more (`--only stack,tunnel,http`), or start with `--beside 2`.

A suite whose needs are missing is shown as SKIPPED with the reason. It never counts as passed. The
last line says how many passed, failed and were skipped. What a suite printed is in
`test/out/<suite>.log`.

## What you need

- Git for Windows (it brings bash and openssl), Python 3, Rust, and what `sh setup.sh` fetches.
- `pip install -r test/requirements.txt`, for Python itself and not inside a virtual environment. On
  Windows a virtual environment's `python.exe` starts the real one as a second process, and suites
  that end a stand-in program and then look for it (`tunnel` is one) find that second one alive.
- Node.js for the window suites.
- Microsoft Edge for the suites that compare with a web page, and for `e2e` and `live`. Set
  `KNET_EDGE` if `e2e` or `proxy` does not find it.

Tools are looked for in `.tools` of the repository, or in `KNET_TOOLS`. The compiler is
`kryos/bin/kryos.exe`, or `KRYOS`.

The files in `test/free/samples/` are shaped by or recorded from answers of Riseup's and VPN Gate's
services, for testing. That data is not Northtek's and is not covered by knet's licence.

## The suites

"Default" means the suite is in the default set. The minutes are rough, measured on one PC with the
suite alone where a default suite could be timed, and include building the test program.

| Suite | What it checks | Needs beyond the compiler | Default | Minutes |
| --- | --- | --- | --- | --- |
| app | the whole program against stand-ins | Node.js, openssl | yes | 20 |
| service | knet's Windows part, without installing it | | yes | 2 |
| server | the tunnel server | openssl | yes | 8 |
| link | the link to the helper and the packet process, name lookups | cargo | yes | 5 |
| mem | raw memory, shared slots, locks | | yes | 1 |
| natives | the runtime functions knet adds | | yes | 1 |
| stack | TCP and UDP for adapter packets | cargo | yes | 5 |
| winnet | the Windows calls for adapter, routes, DNS and firewall | cargo, wintun.dll | yes | 2 |
| wg | WireGuard against BoringTun, and the Rust unit tests | cargo, Kryos source | yes | 11 first time |
| free | the free server lists and picking a server | openssl, cryptography | yes | 2 |
| tools | web requests and the network tools | openssl | yes | 1 |
| proxy | the SOCKS5 and HTTP proxy | openssl | yes | 13 |
| http | the local API the window talks to | | yes | 1 |
| wire | the tunnel protocol and the pairing code | | yes | 2 |
| rules | program and site rules, tracker list, DNS messages | | yes | 1 |
| stats | the live table and the rates | | yes | 1 |
| win | Windows helpers | a desktop session | yes | 1 |
| json | the JSON code | | yes | 1 |
| pack | the check of the libraries against osv.dev, with a stand-in for osv.dev | (no compiler) | yes | 1 |
| tunnel | the process that carries a VPN connection | | yes | 6 |
| ovpn | OpenVPN and `.ovpn` files | cargo, cryptography, Kryos source | yes | 1 |
| vpnd | the pretend VPN service other tests use | cargo, cryptography (no compiler) | yes | 3 |
| far | TCP and UDP through a tunnel | cargo, the optimised build | yes | 3 |
| page 1, page 2 | what knet's window does | Node.js | yes | 8 each |
| own | what only knet's own window does | Node.js | yes | 5 |
| look base | the element tree and state of the window | | yes | 1 |
| look text, tree, box | text widths, views and layout against a web page | Node.js, Edge | yes | 2 to 5 |
| look draw | painting against pictures of the web page | Node.js, Edge, pillow, numpy | yes | 3 |
| trackers | the download of the tracker list | internet | no | 2 |
| update | looking for a new version: only when switched on, and once a day | internet | no | 3 |
| window | the packaged program's window | packaged program | no | 1 |
| install, planted | the installer | packaged program | no | 5 |
| e2e | the whole chain with real web sites | packaged program, internet, Edge, cargo | no | 6 |
| live | the real free servers | packaged program, internet, Edge | no | 15 |
| winvm | the parts that need administrator rights, in a test Windows | packaged program, the test machine | no | 90 |

"Packaged program" means `dist/knet`. `one.py` builds it first when a chosen suite needs it.

## How the stand-ins work

- `127.77.0.0/16` plays the internet. A copy of `src/addr.kry` made for the test treats it as
  public (`common/patch_addr.py`). Test sites and servers listen there.
- With `KNET_TEST` set, knet keeps its data in a folder of the test. Registry values go under
  `HKCU\Software\knet-test`, not where the real ones are.
- Fake programs stand in for the part with administrator rights and for the tunnel process.
- `vpnd` is a small VPN service written in Rust that speaks WireGuard and OpenVPN on this PC.
- `winnet` runs the Windows part dry: every call it would make is written down and compared with
  `winnet/plan.expected.txt`. After a change that is meant, run `sh test/winnet/run.sh --update`
  and read the difference. `sh test/winnet/mutate.sh` breaks a copy of the code and checks that
  the tests notice.
- The window suites drive knet's window without showing it, with `design/mock.mjs` answering in
  place of knet.
- Ports for tests are handed out through `%TEMP%\knet-test`, so that two runs do not take the same.

## Real network and virtual machines

With `--all` the parts below that need the internet run too. By hand, set the variable.

| What | When it runs |
| --- | --- |
| real web sites in `proxy`, a real name lookup in `link` | `KNET_INTERNET=1` |
| OpenVPN against Debian's server in a Linux machine (`ovpn server`) | `KNET_VM=1` |
| the real free servers in `ovpn` (run by volunteers, so use it seldom) | `KNET_LIVE=1` |
| `sh test/tools/run.sh tunnel` | only by hand; it prints this network's addresses |
| `sh test/tools/run.sh update` | only by hand; it asks GitHub for knet's newest release |

The Linux machine is QEMU with Debian, without administrator rights. `linux/vm/fetch.py` downloads
it, `linux/vm/up.sh` starts it. The scripts in `test/server/vm` and `linux/test` run inside it, by
hand.

The test Windows for `winvm` needs Microsoft's evaluation disk of Windows Server 2025, which you
download yourself. Put it at `.tools/winvm/server2025.vhdx` or name it in `KNET_WINVM_IMAGE`. Run
`python -I linux/vm/fetch.py` and `python -I test/winvm/fetch.py` for QEMU and its firmware, then
`python -I test/winvm/winvm.py prepare` once. It takes long.

`test/live/live.py`, `service_live.py` and `tunnel_live.py` are tests to run and watch on a real
PC. Some change the network or ask for administrator rights. Read the top of each file first.
