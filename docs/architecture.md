# How knet is built

For developers who want to understand or change knet. Related pages:

- [source-map.md](source-map.md): every file and its function prefix
- [window.md](window.md): how the window draws itself
- [calling.md](calling.md): what you must know before calling a module
- [kryos-notes.md](kryos-notes.md): pitfalls of the Kryos language
- [building.md](building.md) and [../test/README.md](../test/README.md): build and test

knet is one Windows program, `knet.exe`, written in Kryos. It can send chosen programs, the browsers or
everything on the PC through a tunnel. The tunnel leads to a free server (Riseup, or VPN Gate volunteers),
to the server of a WireGuard or OpenVPN file, or to a Linux server you rent that runs knet's own server.

The product code is Kryos. The exceptions are the changes to the Kryos runtime (Rust, `runtime/`), the
style sheet `ui/app.css` that says how the window looks, the installer (PowerShell) and the server install
scripts (sh).

## Processes and rights

| Process | Started as | Rights | What it does |
| --- | --- | --- | --- |
| main | `knet.exe` or `knet.exe --background` | the user's | the switch, local proxy, local API, tray icon |
| window | `knet.exe window <port> <code>` | the user's | draws the window, talks to the local API |
| watch | `knet.exe watch <pid>` | the user's | puts the Windows proxy back when the main process ends without doing it |
| tunnel | `knet.exe tunnel` | the user's | one WireGuard or OpenVPN tunnel |
| practice server | `knet.exe server --practice` | the user's | knet's own server on 127.0.0.1 |
| helper | `knet.exe helper <port> <secret>` | administrator | kill switch, adapter, routes, DNS, spare addresses |
| packet process | `knet.exe pump <port> <secret>` | started by the helper | turns adapter packets into connections |

Why it is split:

- The window is a process of its own, so a fault in it cannot touch the tunnel. The main process opens it
  again, and gives up after the third time in a row.
- Only the helper needs administrator rights, and only mode "everything" and spare addresses need the helper.
- The packet process reads other programs' packets. After it has opened the adapter it removes all its
  privileges, lowers its integrity level and forbids itself child processes (`pump.kry`).
- The helper ties the packet process to a job object, so it ends with the helper.

Commands for people and scripts: `knet`, `knet --background`, `knet restore` (put the Windows proxy back
after a crash), `knet setup` and `knet server` (see [rented-server.md](rented-server.md)). The others
(`helper`, `part`, `pump`, `tunnel`, `window`, `watch`, `service`, `service-install`, `service-remove`,
`service-dry`) are started by knet or its tests.

### The helper and the service

With administrator rights the helper runs only from `%ProgramFiles%\knet`, where other programs of the
user cannot swap the file. `knet.exe part` puts the copy there: it copies `knet.exe` and `wintun.dll`
under temporary names, compares them, checks the SHA-256 of `wintun.dll` and renames them. It also adds
Windows Firewall rules named `knet` that block incoming connections to knet.

The helper can also be installed as a Windows service (`service.kry`). Then knet starts it without a
Windows question. The service listens on nothing. It connects back to the port it was given and serves only
a program that runs as the same user, at medium integrity or higher, outside an app container, and whose
file has the same bytes as the protected copy.

The helper takes a fixed set of words. No path, command or registry name ever comes in from outside.

## How a connection goes

### Modes

| Mode | How programs reach knet | What is not covered |
| --- | --- | --- |
| `apps` | you point a program at the proxy on 127.0.0.1 | every program you did not point there |
| `browsers` | knet sets the Windows proxy | programs that ignore it, and WebRTC in web pages |
| `everything` | a Wintun adapter and routes, set by the helper | virtual machines of WSL and Hyper-V |

### From a program to a site

In `apps` and `browsers`: program, then `proxy.kry`, then `flow.kry`. In `everything`: program, adapter,
packet process (`stack.kry` answers TCP and UDP as if it were the site), inner link, `link.kry`, then
`flow.kry`.

`flow.kry` finds the program, asks `rules.kry`, and then does one of three things: tunnel, direct or
blocked. A connection that should use the tunnel fails when the tunnel is down. It never goes direct
instead.

The tunnel part depends on the server:

- Rented server or practice server: `pool.kry` keeps signed-in TLS connections ready. One connection to a
  site is one connection to the server.
- WireGuard or OpenVPN (files and free servers): knet starts the practice server with `--way`, and it makes
  every connection through the `knet tunnel` process. That process speaks WireGuard or OpenVPN and has its
  own TCP and UDP (`far.kry`), so no adapter is needed.

Direct connections in mode `everything` leave by the real adapter (`around.kry`), or they would come back
into knet's own.

### The local proxy

127.0.0.1, port 1080 unless changed. If another program holds the port when knet turns on, knet takes the
next free one of the twenty after it, changes the setting and says so (`core_listen_near`). SOCKS5 (CONNECT
only), HTTP CONNECT and plain `http://` requests, told apart by the first byte. It serves the programs of
the sign-in (Windows session) knet runs in and Windows' services in session 0. Whose a connection is:
Windows names the process that made its socket (`win_peer_owner`, with the time the socket was made), also
after that process has ended and another uses the socket, and keeps the ended one and its id for as long
as the connection lives. The connection is looked up by both addresses and both port numbers: the port
numbers alone can be had a second time at another loopback address, even those of knet's own end. The session and start of that process come from `win_pid_facts`, which falls back
to the list of processes when Windows does not let an ordinary user open it. Turned away with SOCKS reply 2
or a 403 page (`proxy_why`, `proxy_ours`): a caller from another session; a connection for which Windows
names no process, or none it tells about; any caller while knet does not know its own session; and one
whose process started more than two seconds after the socket was made, since its id then belonged to
another. A process that seems to start in the future means
the clock was set back, and then the session alone decides. Outside any sign-in (session 0) only two kinds are served: a process that
holds a running service, as the Service Control Manager lists them (`win_pid_service`), and a process of
knet's own account (`win_pid_mine`). The programs of people signed in from afar, over SSH or the like, run
there too and are neither: refused as well (`proxy_why` 3). Windows shows an ordinary program no account
for a process with administrator rights in another logon, so the user's own such sign-in is refused too. The first refusal of each kind is noted in
What happened. Loopback destinations are refused. Private addresses follow the `lan`
setting. A request in ordinary web form (`GET /`) gets 400, so a web page cannot use the port.

### The switch

Other code only says what is wanted (on or off, settings) and counts a change. One worker thread in
`core.kry` compares that with what is done and moves step by step. Between steps it looks at the counter,
so "off" during "connecting" counts at once.

What protects you stays in place until one of these happens: knet is turned off or quits, the new mode's
protection is there and the tunnel works, the trial minute runs out, or (mode `everything`, kill switch
off) the tunnel was down for 10 seconds.

- Trial minute: with `try_first` on, mode `everything` goes back after one minute unless the user says Keep.
  After that, only the user turns knet on again.
- Retries: after 1, 2, 5, 10 and 20 seconds, then every 30.
- Watching: a ping through the tunnel every 5 seconds. Two without an answer mean the tunnel is gone.
- A firewall that keeps knet itself offline is noticed (`core_barred`), named, and tried again at once when
  it lets knet through.
- Pause (5, 15 or 60 minutes) and "turn on when the network is new" never make Windows ask. If it would
  have to, knet stays off and says why.

## Protocols

Numbers on the wire are in network byte order. An address is always 16 raw bytes: IPv6, or IPv4 written as
`::ffff:a.b.c.d`.

### Window to knet: the local API

HTTP on 127.0.0.1, any free port. There are no pages: everything outside `/api/` is a 404.

- `Host` must be exactly `127.0.0.1:<port>`. An `Origin`, if sent, must match.
- Every call but `hello` and `wake` needs the header `X-Knet-Key`.
- The window gets a one-time code on its command line (good for one minute, once) and trades it for the key
  with `POST /api/hello`.
- A second `knet.exe` reads port and wake secret from `run.json` and sends `POST /api/wake`. It gets no key.
- Every answer is JSON. An error is 4xx or 5xx with `{"error": "A plain sentence."}`.

| Call | Body, and what it does |
| --- | --- |
| `GET state` | the whole picture, asked once a second |
| `GET history` | bytes per second, last 300 seconds |
| `GET connections`, `addresses`, `events?after=N` | live table, made-up addresses, events |
| `GET settings`, `PUT settings` | any subset of the settings |
| `GET servers`, `GET free`, `GET rules` | the lists |
| `POST connect` | `{mode?, server?, country?}`; `country` goes with server `free`, `""` is the fastest |
| `POST disconnect`, `keep`, `restore`, `quit` | `restore` removes what a knet that was ended hard left behind |
| `POST pause` | `{minutes: 5, 15 or 60}` |
| `POST network/known` | `{known}` |
| `POST address/new` | other generated addresses, or another free server of the same country |
| `POST connections/close` | `{id}` or `{all: true}` |
| `POST servers/pair` | `{code, name?}` |
| `POST servers/way` | `{text, name?, user?, pass?}`: a `.conf` or `.ovpn` file |
| `POST servers/rename`, `remove`, `test`, `fastest`, `install` | `install` takes `{host, user, port}` and opens a terminal |
| `POST free/load` | fetch the server lists again |
| `POST rules` | `{kind: program or site, match, action: tunnel, direct or block}` |
| `POST rules/remove`, `rules/trackers` | `{id}`; `{on}` or `{update: true}` |
| `POST tools/<name>` | leaks, speed, devices, ports, dns, trace, ping, addresses; answers `{job}` |
| `GET jobs/<id>`, `POST jobs/<id>/stop` | progress and result |
| `POST service/install`, `service/remove` | asks Windows once |

The answers are built in `api.kry`. `design/mock.mjs` plays the same API for tests.

The settings (`cfg_names` in `config.kry`): `mode`, `server`, `choice`, `minutes`, `only_generated`,
`close_on_new`, `proxy_port`, `lan`, `kill_switch`, `block_quic`, `dns`, `start_with_windows`,
`connect_on_start`, `keep_running`, `check_address`, `laptop_addresses`, `try_first`, `auto_on`,
`auto_next`, `country`, `riseup`, `volunteers`, `move_minutes`.

### Main process to helper

The main process listens on 127.0.0.1; the helper connects to it. The same listener takes the packet
process.

Hello, in lines: the helper sends `knet-helper 1 <nonce>`, knet answers with an HMAC-SHA256 of that nonce
and its own nonce, the helper answers with an HMAC of knet's. Each side proves it knows the secret without
sending it. The secret is on the helper's command line, so knet also checks that the other end of the
connection is its protected copy (or the process Windows names as the service).

```
up <addr[,addr...]|local> <port> <kill 0|1> <lan 0|1> <quic 0|1> <trial 0|1>
keep
down
addresses <0..64>
bye

state off|up|blocked|failed [sentence]
addresses [addr,addr,...]
trial <seconds>        trial over
done [sentence]        exactly one for every word, last
```

`up` while something is in place changes it without lifting it. `local` means this PC is the way out.
Order up: block, adapter, addresses, route to the server, DNS, packet process, default routes. Down is the
reverse, the block last. A step that fails undoes everything and names itself. A line is at most 1,024
bytes, with at most 8 server addresses and 64 spare addresses.

### Packet process to knet: the inner link

One TCP connection on 127.0.0.1 per flow.

```
secret(32) | kind(1) | program_port(2) | destination(16) | port(2)      then one byte: status
kind: 1 TCP, 2 UDP, 4 DNS
```

Status 0 means open; the others are those of the server protocol, plus 8 (the tunnel is down) and 9
(blocked by a rule or the tracker list). After 0, TCP copies raw bytes. UDP carries frames
`len(2) | addr(16) | port(2) | payload`. DNS carries `len(2) | message`, many questions at once.

### Practice server to the tunnel process

The same idea, one connection per flow (`inner.kry`):

```
secret(32) | kind(1) | zero(2) | addr(16) | port(2)      then one byte: status
kind: 1 TCP, 2 UDP, 3 what the tunnel has (then IPv4(16) | IPv6(16) follow)
```

An address of 15 zero bytes and a number (1, 2, ...) means the tunnel's name server of that number.

### Main process and the tunnel process

The main process (`way.kry`) passes everything secret on standard input:

```
secret(32) | kind(1) | names(1) | zero(2) | text_len(4) | user_len(2) | pass_len(2) | text | user | pass
kind: 1 WireGuard, 2 OpenVPN.  names: 0 the tunnel's name servers, 1 names over TLS
```

Standard input then stays open. When it closes, also because the main process was ended hard, the tunnel
ends. The tunnel answers in lines: `port <n>`, `state <1 to 4> [sentence]` (1 starting, 2 up, 3 the server
does not answer, 4 failed for good), `net <ipv4> <ipv6> <name servers>` (`-` for none), `reach <0|1>` and `far <milliseconds>`. A tunnel
that ends by itself three times in a row is not started again.

The practice server started with `--way tunnel-<port>` (or `tls-<port>`) reads the tunnel's secret and
inner port from its standard input.

### knet to your own server

Inside TLS 1.3. knet accepts exactly the certificate whose SHA-256 is in the pairing code. The client
speaks first.

```
hello    version(1)=2 | token(32)
welcome  status(1)=0 | flags(1) | prefix(16) | prefix_len(1) | public4(16)
         flags: 1 has IPv6, 2 can generate addresses, 4 carries UDP
request  kind(1) | exit(16) | family(1) | host_len(1) | host | port(2)
         kind: 1 TCP, 2 UDP, 3 echo, 4 DNS.  exit: source address, or zeros for the server's own
         family: 0 any (IPv6 first when exit is set), 4 only IPv4, 6 only IPv6
reply    status(1) | addr(16)        addr: the local address the server used
         status: 0 connected, 1 refused or unreachable, 2 no such name, 3 not allowed, 4 too slow,
         5 no IPv6 for this site, 6 server is full, 7 bad request
```

- A wrong token or version gets no answer. The server closes when the sign-in time is over.
- After a status other than 0 the connection is idle again and can be reused.
- TCP: raw bytes both ways, half-close kept. After the first end, 60 seconds without data close the rest.
- UDP: frames `len(2) | addr(16) | port(2) | payload`. Destinations are checked like TCP ones, replies are
  passed on only from addresses the flow has sent to. Ends after 2 minutes without a frame.
- DNS: `len(2) | message` both ways. An empty host means the server's own name server. A name server that
  is not public is allowed only when it is that one. Ends after 10 minutes without a message.
- Echo: status 0, then idle. The client measures the round trip with it.

Strangers get a TLS handshake and silence. The server resolves names first, checks every address and
connects to the checked address, never back through the name. Not allowed: every address that is not public
(loopback, private, link-local, 100.64/10, documentation, multicast, reserved, IPv4 inside IPv6 forms) and
the server's own. The server writes no destinations anywhere.

The server folder holds `cert.pem`, `key.pem`, `token` (64 hex characters) and `server.conf`.

| `server.conf` | Default |
| --- | --- |
| `signin_seconds` (handshake and sign-in together) | 8 |
| `waiting` (not yet signed in) / `waiting_each` (per address) | 256 / 8 (64 for an address that signed in before) |
| `connections` (signed in; more are answered with status 6) | 2048 |
| `idle_minutes` | 10 |
| `connect_seconds` / `connect_seconds_all` | 4 / 12 |

Also: `host`, `port`, `prefix`, `public4`, `listen`, `nameserver`. When the waiting places are full, the
oldest waiting connection makes room. Nobody is banned for wrong tokens: guessing 256 bits is hopeless,
and a ban could lock out the owner of the server. `--practice` listens on 127.0.0.1 only.

Pairing code: `knet1.` and base64url without padding of
`version(1)=1 | pin(32) | token(32) | port(2) | host_len(1) | host | check(4)`, where `check` is the first 4
bytes of SHA-256 of what comes before it. It is a secret.

## Generated addresses

With your own server, `exit.kry` picks the 16-byte source address of each connection.

| `choice` | Address |
| --- | --- |
| `server` | the server's own |
| `fixed` | one generated address until "New address" |
| `site` | one per site (`mail.example.co.uk` counts as `example.co.uk`); the default |
| `timer` | one for everything, new every N minutes |
| `connection` | a new one for every connection |

The network bits come from the server's prefix (length 32 to 120), the rest from HMAC-SHA256 under a random
seed that lives only in memory, or from random bytes for `connection`. "New address" replaces the seed. A
site with only IPv4 sees the server's one IPv4 address; `only_generated` refuses such sites instead. Some
sites treat a whole /64 as one visitor.

## Kill switch and filters

`guard.kry` uses the Windows Filtering Platform from user mode, with its own provider and sublayer in a
dynamic session. Windows removes every filter when the helper ends, however it ends. The sublayer weight is
0x4000, in the middle, so another firewall can stand above it, and no permit carries "clear action right".
Provider and sublayer keys are new for each run, so a new helper can block before an old one lets go.

Filters are set at connect and accept, for IPv4 and IPv6. The heaviest matching filter decides:

| Weight | Filter | When |
| --- | --- | --- |
| 15 | the main `knet.exe` and loopback: allowed | always |
| 14 | QUIC (UDP to port 443): blocked | `block_quic` |
| 13 | the knet adapter: allowed | adapter exists |
| 12 | TCP and UDP to ports 53 and 853: blocked | always |
| 10 | DHCP, IPv6 neighbour discovery: allowed | kill switch |
| 10 | local IPv4 and IPv6 ranges, multicast: allowed | kill switch and `lan` |
| 2 | everything else: blocked | kill switch |

A change replaces all filters in one transaction. Traffic that Windows forwards for virtual machines (WSL
in NAT mode, Hyper-V) does not pass these layers. The kill switch works in mode `everything` only.

## Free servers

`free.kry` gets Riseup's gateway list, client certificate and CA from `riseup.net`, and the VPN Gate relay
list from `www.vpngate.net`. It caches them in `free.json`, with private keys encrypted for the Windows
user. Lists older than 12 hours are fetched again. A fetch that failed is repeated after 10 seconds when
nobody was reached, else after 30 seconds; then after 2, 10 and 30 minutes, then every hour, each time plus
up to a quarter by chance. A new network, turning knet on and "Try again" let it try at once; a service that
did answer is still left alone for half a minute.

- Before the user says yes to Riseup (`riseup`), knet asks Riseup only for its public list of servers, to
  show the countries: no certificate, and no connection to its servers. The VPN Gate list is fetched too.
  No volunteer's server is used before a yes of its own (`volunteers`).
- Everything in these lists was written by strangers. A server is used only with a public IPv4 address,
  good ports and a known country. knet writes its `.ovpn` text itself from the few values it understands.
- For servers that are not Riseup's, names are looked up over TLS.
- "The fastest" is outside the country Windows is set to. Relays marked "Academic Use Only" are used last.
- When a server fails: another one in the country, the same one again, then, with `auto_next` on, the
  fastest anywhere. A server that lets knet in and passes nothing on is left alone for 6 hours.
- Requests to riseup.net, vpngate.net and for the tracker list (adguardteam.github.io) carry
  `User-Agent: knet/1.0.3 (+https://github.com/NORTHTEKDevs/knet)`.

## Files on disk

Program: `%LOCALAPPDATA%\Programs\knet` (installer). Protected copy: `%ProgramFiles%\knet`.

Data, in `%LOCALAPPDATA%\knet`:

| File | What |
| --- | --- |
| `config.json` | settings, servers, rules; tokens encrypted with Windows data protection |
| `config.broken.json` | a damaged `config.json`, set aside |
| `ways\<id>` | a WireGuard or OpenVPN file with its sign-in, encrypted |
| `free.json` | the free server lists |
| `trackers.txt` | a tracker list newer than the shipped one |
| `run.json` | port and wake secret of the running knet |
| `status.json` | state for other programs; no address, site, key or port |
| `proxy.saved` | the Windows proxy setting from before |
| `window.txt` | where the window stood |
| `practice\` | the practice server's keys and settings |

Registry: the Windows proxy setting, `Run` and `RunOnce` in the user's part; `HKCU\Software\knet` (a call
left for a service that still blocks); `HKLM\SOFTWARE\knet-left` (routes and addresses the helper has to
clean up).

knet never writes where you go: no host names, addresses or program names in any log or file. The live
table is in memory only. Rules you add yourself are saved in `config.json`.

## Limits, and why

Lengths from outside are checked before use, every wait has a limit, and every table has a fixed size with a
plain answer when it is full. So memory stays bounded whatever a program, a server or a list sends.

| What | Limit |
| --- | --- |
| Local API | head 8 KB, body 64 KB, 10 s per request, 30 s idle, 64 connections |
| JSON from outside | 64 KB, 8 levels, 1,024 values |
| Live table | 2,048 open, 100 ended, 200 events, 300 s of history |
| Rules; tracker list | 512; 32 MB and 786,432 names |
| Proxy; connections in `flow.kry` | 1,024; 4,096 |
| Packet process | 4,096 TCP and 1,024 UDP flows |
| One tunnel | 2,048 connections, 256 MB of buffers |
| Stored server entries; known networks | 18; 64 |

Known limits of mode "everything": a ping does not go through the adapter, incoming IP fragments are not put
together again, and Windows runs short of outgoing ports above roughly 6,000 new connections in two minutes.

`std::json` is not used for outside text because it ends the whole program on some input.

## Shared slots

`spawn` copies values, so threads share only numbers. `mem.kry` has one block of 512 numbers for the whole
program (`g_get`, `g_set`, `g_add`). There is no check by the compiler: take only unused numbers.

| Slots | Owner | Notes |
| --- | --- | --- |
| 0-69 | `core.kry` | listed above `CORE_T`; 54-56 and 59 are unused. Also read and set by `api`, `comfort`, `main`, `nets`, `tools` |
| 90, 92-97 | `main.kry` | 90 quit asked (also set by `api`), 93 open the window (set by `http`) |
| 150-157 | `netcfg.kry` 150-152, `guard.kry` 153-157 | |
| 160-173 | `wintun.kry` | |
| 186 | `helper.kry` | |
| 280-285 | `proxy.kry` | `PROXY_G_*` |
| 400 | `server.kry` | where the server's state block is |
| 480-486 | `flow.kry` | `FLOW_G_*` |

`win_fn(slot, dll, name)` keeps a Windows function address in one of 256 slots. A slot must always mean the
same function.

| Slots | Used by |
| --- | --- |
| 1-39, 56-59, 61-62, 112, 115-123, 149 | `win.kry` (28, 39, 112 are also used elsewhere for the same function) |
| 44-55 | `http.kry` |
| 28, 60, 63, 64, 66, 109, 112 | `core.kry` |
| 65, 116 | `gfx.kry` |
| 70-75 | `link.kry` |
| 91-101 | `tools.kry` |
| 110-111, 113-114, 126 | `config`, `main`, `comfort` |
| 130-163 | the window: `ask`, `edit`, `frame` |
| 200-201 | `test/window/pane` |

## Rules the code keeps

- A connection that should use the tunnel fails when the tunnel does.
- Errors that can reach the screen are plain sentences: what happened, what to do.
- Tests never change the PC's network: the code that does runs as a dry run that prints the calls.
  `KNET_TEST=<folder>` moves data and registry writes into test places (see the head of `main.kry`).

## Tests of the parts

Most modules have a suite in `test/<module>/` that builds the module into a program of its own. The parts
that need the whole program are in `test/app/`, the window in `test/window/` and `test/ui/`.
[test/README.md](../test/README.md) says how to run them.
