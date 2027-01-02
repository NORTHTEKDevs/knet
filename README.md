<picture>
  <source media="(max-width: 600px)" srcset="assets/banner-phone.png">
  <img src="assets/banner.png" width="100%" alt="knet: see what your programs connect to, and decide which way each connection goes. One window. No account. In it: VPN, rules, tracker blocking, network tools. Runs on Windows 10 and 11.">
</picture>

<a href="https://github.com/NORTHTEKDevs/knet/releases/latest"><img src="assets/download.png" width="160" alt="Download"></a>

[Install](#install) · [Why you would want it](#why-you-would-want-it) · [What is in it](#what-is-in-it) · [Limits](#before-you-trust-it) · [Docs](docs/README.md)

[![Release](https://img.shields.io/github/v/release/NORTHTEKDevs/knet?color=0a5db0&labelColor=1c1e21)](https://github.com/NORTHTEKDevs/knet/releases/latest)
[![Licence: GPL-3.0-or-later](https://img.shields.io/badge/licence-GPL--3.0--or--later-0a5db0.svg?labelColor=1c1e21)](LICENSE)
[![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-0a5db0.svg?labelColor=1c1e21)](#platform-support)
[![Written in Kryos](https://img.shields.io/badge/written%20in-Kryos-0a5db0.svg?labelColor=1c1e21)](https://github.com/NORTHTEKDevs/kryos-lang)
[![1.0.3 checked: 51 of 51 suites](https://img.shields.io/badge/1.0.3%20checked-51%20of%2051%20suites-0a5db0.svg?labelColor=1c1e21)](docs/releases.md)

<p>
<img src="docs/pictures/home.png" width="100%" alt="The knet window, switched on. Home says the country (Netherlands), the address sites see, who can see what along the way, a chart of the traffic, and the programs that are connected right now with the way each one goes: tunnel or direct.">
</p>

The pictures on this page show knet's own window with example data: the
programs, sites and addresses in them are made up.

knet is a network toolbox for Windows: one program with a window of its own.
It shows what your programs connect to. For each program and each site you
decide whether it goes through an encrypted tunnel, straight from home, or
nowhere. It brings the servers for the tunnel, a kill switch, a list of
trackers to block, and eight network tools.

A VPN is one part of it. The rest is what a VPN app usually leaves out: seeing
what happens, and choosing per program.

At the start knet carries your browsers and most apps: everything that follows
the Windows proxy setting. Some games, apps and video calls go past it, and
knet does not see those. "Everything on this PC" carries all traffic, and only
there does the kill switch work.

**Nobody needs an account for knet, and you pay nothing for it or for the free
servers.** It sends no statistics. Only the servers of a VPN company, or a
server you rent yourself, need an account with that company.

## Why you would want it

- **You want to know what a program is talking to.** Open Connections, and
  stop or reroute it with one click.
- **You want one program in another country, not the whole PC.** Choose
  "Chosen programs" and give that program knet's address; Home has a button
  that copies it. No administrator rights.
- **You have a VPN subscription and do not want its app.** Drop its WireGuard
  or OpenVPN file into knet and keep rules, tracker blocking and the tools.
- **You want a tunnel without an account or a payment.** The free servers need
  neither. They are shared and slower than a paid service.
- **You run your own server.** knet sets it up, and can show each site a
  different address of yours.
- **Something is slow or leaking and you want to find out.** The tools are in
  the same window, and the speed test measures with and without the tunnel.
- **You want to read what you run.** It is written in Kryos, with about 4,600
  lines of Rust added to the language's runtime, and has a documented design
  and tests you can run: [how it is built](docs/architecture.md).

When another tool is the right one, an application firewall or the official
VPN programs for example: [knet and the alternatives](docs/comparison.md).

## What is in it

<p>
<picture>
  <source media="(max-width: 600px)" srcset="assets/box-phone.png">
  <img src="assets/box.png" width="100%" alt="In the box, one program with six jobs. See: connections, live: which program talks to which site, how much, and by which way. Steer: a rule for each program and site: through the tunnel, straight from home, or not at all. Tunnel: three kinds of server: free ones, the files of a VPN service, or a server of your own. Shield: protection built in: a kill switch, a list of trackers to block, and a check for leaks. Check: eight network tools: speed, devices on your Wi-Fi, open ports, names, trace, ping. Own: yours, not a service: no account, no statistics, and source you can read and build.">
</picture>
</p>

### See

- **Connections, live.** Which program talks to which site right now, how
  much, and which way it goes. You can close a connection, or send that
  program or site direct or block it from then on. It lists what goes through
  knet, and is never saved.
- **Who can see what.** Home draws the way from your PC to the site and says
  at each stop what that stop can see: your provider, the server, the site.
- **What happened.** What knet did since it started, in sentences: a server
  that stopped answering, a port that was taken, a file that lacks a check.
  Without the sites you visited.

<img src="docs/pictures/connections.png" width="100%" alt="The Connections page: a table of programs, the sites they talk to, the amount, and whether each goes through the tunnel or direct, with buttons to close one or to make a rule.">

### Steer

- **A rule for each program and each site:** Tunnel, Direct or Block. A rule
  for a program wins over a rule for a site. Rules reach the programs that use
  knet.
- **Three choices of how much goes through knet:**

  | Choice | What it covers | Administrator rights |
  | --- | --- | --- |
  | Chosen programs | Only programs you point at knet (SOCKS5 or HTTP, 127.0.0.1, port 1080) | No |
  | Browsers and most apps | Everything that follows the Windows proxy setting. The choice at the start | No |
  | Everything on this PC | All traffic, through a network adapter, with a kill switch | Windows asks once |

- **Home network:** reach printers and other devices near you directly, or
  block them.
- **Who looks up site names,** and whether browsers stay on the older web
  connection (QUIC blocked), which runs better through a tunnel.

<img src="docs/pictures/rules.png" width="100%" alt="The Rules page: rules for programs and for sites, each set to Tunnel, Direct or Block, and the switch for blocking known trackers.">

### Tunnel

- **Free servers, no account.** Those of [Riseup](https://riseup.net), a small
  non-profit that lives on [donations](https://riseup.net/donate). knet asks
  before the first use. More countries come from VPN Gate, where volunteers
  share their computers; these are strangers, so they stay off until you say
  yes.
- **The files of your VPN service.** WireGuard (.conf) and OpenVPN&reg;
  (.ovpn). Drop them into the window. knet has its own code for both
  protocols, so it needs neither of the official programs.
- **A server of your own.** A small Linux server you rent; knet can set it up
  from the window. With a routed IPv6 block, sites can see a new address for
  each site, for each connection, on a timer, or when you ask. The
  [guide](docs/rented-server.md) has not been tried with a real account at any
  provider.
- **Fastest, new address, and what to do when a server stops answering:** knet
  takes the quickest free server outside your country, moves to another one
  when you ask or on a timer, and takes the next one when one goes quiet. With
  several files of your own, "Use the fastest file" tries them and picks the
  quickest.

<img src="docs/pictures/servers.png" width="100%" alt="The Servers page: countries to choose from, the free servers, your own files and your own server.">

### Shield

- **Kill switch.** With "Everything on this PC": if the tunnel drops, traffic
  stops instead of going out from home. The first time, "Everything" runs for
  one minute on trial and goes back by itself unless you press **Keep**.
- **Tracker blocking.** Names on the AdGuard DNS filter do not load. On at the
  start; one switch turns it off.
- **Other people's programs are turned away.** In the first two choices the
  local proxy serves only the programs of the Windows sign-in knet runs in, and
  Windows' own services. Somebody signed in to the PC from afar, over SSH, is
  turned away too. Web pages should not be able to use it.
- **Your keys stay yours.** Server keys, imported files and their passwords
  are encrypted with Windows data protection for your account.
- **It tells you what it does.** A port that was taken, a server that lets
  nothing through, an OpenVPN file that does not check that the other side is
  a server: "What happened" says it in plain sentences. Such a file is still
  added; with it, somebody else who has a certificate of the same service could
  pose as its server.

### Check

Eight tools on one page. Nothing runs until you press the button.

| Tool | What it does |
| --- | --- |
| Leak check | Looks for your home address showing through. |
| Speed test | Measures with and without the tunnel. |
| My addresses | Asks a web service five times which address it sees. |
| Devices on my Wi-Fi | Lists what answers on your home network. |
| Open doors on a machine (port check) | Sees which ports on a machine answer. Only check machines you are allowed to. |
| Look up a name (DNS) | Turns a name into addresses. |
| Stops on the way (trace) | Shows the path to a site. |
| Time to reach a site (ping) | Shows how fast a site answers. |

<img src="docs/pictures/check.png" width="100%" alt="The Tools page with the leak check run: what a site sees with knet and without it.">

### Every day

- **Pause** for 5 minutes, 15 minutes or an hour. Then knet turns on again by
  itself.
- **New networks.** When you join a Wi-Fi or cable network knet does not know,
  Home says so, and knet can turn on by itself on every network you have not
  marked as yours.
- **Starting.** knet can start when you sign in, turn on when it starts, and
  keep running when the window is closed. The icon by the clock opens it,
  turns it on or off, gives a new address, and quits.
- **Keys.** Ctrl+K searches for a command, Ctrl+Enter turns knet on or off, N
  gives a new address.

### Own

- **No account, no statistics.** The project runs no servers and receives
  nothing from your PC. [What knet contacts](#what-knet-contacts) is one
  table.
- **One program, its own window.** No browser inside, no background service
  unless you approve one. It installs for your Windows account without
  administrator rights and uninstalls from Windows Settings.
- **Open source you can build.** Two commands build knet from a clean clone:
  [Build it yourself](#build-it-yourself).

Everything, page by page: [docs/using.md](docs/using.md).

## Checked, not claimed

<p>
<picture>
  <source media="(max-width: 600px)" srcset="assets/checked-phone.png">
  <img src="assets/checked.png" width="100%" alt="Checked, not claimed, for knet 1.0.3. 51 of 51 test suites passed on the build you download. 237 of 237 checks passed in a test Windows, as administrator: kill switch, service, restart, uninstall. 0 known holes in the 175 libraries inside, asked at osv.dev. 0 accounts, payments or statistics sent home. The tests are in the repository: python -u test/one.py --all.">
</picture>
</p>

These are the numbers of the 1.0.3 release, from the build that is in the
download, not from a build beside it.

- **51 of 51 suites,** more than 3,200 checks: the two VPN protocols against
  other implementations, the proxy, the rules, the installer, the real window
  with a real mouse, a real browser through knet, and the real free servers.
- **237 of 237 in a test Windows,** a virtual machine where the
  administrator's Yes is really pressed and the machine's network card is recorded to see that nothing
  leaves outside the tunnel, and where a second account really signs in over
  SSH and is turned away. That was the second run: a first one was stopped
  after a step of "Everything on this PC" had failed on the busy machine.
  [docs/releases.md](docs/releases.md) says what happened, and the
  [roadmap](ROADMAP.md) has what it showed.
- **0 known holes** in the libraries inside knet, asked at
  [osv.dev](https://osv.dev) on the day of the release. One library is no
  longer maintained by its authors; [SECURITY.md](SECURITY.md) names it.

How a release is made and checked: [docs/releases.md](docs/releases.md). The
tests are in the repository: [test/README.md](test/README.md).

## Before you trust it

Tests are not an audit. Read this first.

- **knet is new.** Its first public release, 1.0.0, was on 31 December 2026.
- **Nobody outside the project has audited it.** It is written in Kryos, a
  young language, and has its own code for the WireGuard and OpenVPN protocols.
  See [SECURITY.md](SECURITY.md).
- **It is not signed.** Windows may warn you, and Smart App Control blocks it.
  [Why, and what is planned](docs/signing.md).
- **The mode "Everything on this PC" was tested in a test Windows only**
  (Windows Server 2025 in a virtual machine), not on everyday PCs.
- **It does not make you anonymous.**
- If your safety depends on a VPN (for example you are a journalist or an
  activist, or VPN use is punished where you are), use the official WireGuard
  or OpenVPN programs, or Tor.

## Install

You need 64-bit Windows 11, or Windows 10 version 2004 or newer, on an Intel or
AMD processor.

1. Download the knet zip from the [latest release](https://github.com/NORTHTEKDevs/knet/releases/latest).
2. Right click the zip, choose Properties, tick **Unblock**, press OK.
3. Unpack the whole zip: right click it and choose **Extract All**.
4. Double click **Install knet**. It installs for your Windows account only and
   does not ask for administrator rights.
5. Open knet and press the switch. The first time, knet asks whether to use the
   free servers of Riseup. Choose **Use Riseup**.

If Windows says it protected your PC, choose **More info**, then **Run anyway**.
If Smart App Control is on (Windows Security, App and browser control), Windows
will not run knet, and there is no way to allow just this one program. We do
not suggest turning that protection off for knet.

**Check the download.** Each release has a second file that ends in `.sha256`.
It holds the SHA-256 of the zip. In PowerShell this shows the SHA-256 of your
download:

```
Get-FileHash knet-1.0.3-windows-x64.zip
```

Both files come from the same page, so this finds a damaged download. It does
not prove who made the release.

**Update.** knet does not update itself. Download the new zip and install it
the same way; your settings stay. Under Settings, "Look for new versions" (off
at the start) lets knet ask GitHub once a day and say when a later version is
there.

**Remove.** Windows Settings, Apps, Installed apps, knet, Uninstall. It asks
whether your settings, servers and keys should be deleted too.

## How a connection goes

<p>
<picture>
  <source media="(max-width: 600px)" srcset="assets/way-phone.png">
  <img src="assets/way.png" width="100%" alt="How a connection goes. A program on your PC asks for a site. knet looks at your rules: a rule for the program wins, then one for the site; with no rule it goes through the tunnel. Then it goes one of three ways. Tunnel: encrypted, to a server; the site sees the server. Direct: from your home connection; the site sees your home address. Block: it goes nowhere; nothing leaves the PC. The Connections page shows which way each one went.">
</picture>
</p>

1. knet is one ordinary program, written in [Kryos](https://github.com/NORTHTEKDevs/kryos-lang).
   It draws its own window. There is no browser inside.
2. Programs reach it through a proxy on your PC (127.0.0.1, port 1080). In
   "Browsers and most apps", knet sets the Windows proxy setting to it and puts
   your setting back afterwards. "Everything on this PC" adds a network adapter
   (Wintun) and a kill switch; that needs administrator rights, so Windows asks.
3. For each connection knet looks at your rules and sends it through the
   tunnel, directly, or nowhere.
4. The tunnel is WireGuard, OpenVPN, or TLS 1.3 to your own server.
5. You can switch it off at any time, from the window or the icon by the
   clock, or pause it for a while.

The one file `knet.exe` runs as several processes, so that a fault in one part
cannot touch the others, and only one small part, which "Everything on this PC"
needs, has administrator rights. The processes, their rights and the reasons:
[docs/architecture.md](docs/architecture.md).

## What it does not hide

Your Wi-Fi and internet company see that you use a server, when and how much.
They do not see which sites you visit through the tunnel.

- **Whoever runs the server sees your home address and which sites you visit.**
  Riseup says it does not keep your address. VPN Gate keeps your address and
  the times for three months or more, and each volunteer's computer keeps where
  you went for two weeks or more. A company that rents you a server knows who
  you are.
- **"Browsers and most apps" does not cover video calls inside web pages, or
  programs that ignore the Windows proxy setting.** Those go out from home and
  can show your home address, and knet does not see them.
- **Sites still know you** by cookies, your browser and the accounts you sign
  in to.
- **The kill switch works with "Everything" only.** WSL and Hyper-V machines go
  past it.
- **If knet ends or crashes** in the other two choices, Windows goes back to
  your normal connection, and traffic goes out from home.
- **The tunnel is not disguised** from a network that wants to block VPNs.
- **"Everything on this PC" is the whole PC.** The traffic of other people who
  are signed in at the same time goes through your server too.

The full list, and what is stored on your PC: [docs/privacy.md](docs/privacy.md).

## What knet contacts

knet has no account and sends no statistics. It looks for new versions only if
you switch that on.

| Who | When | What they see |
| --- | --- | --- |
| riseup.net | For the list of its servers, when it is old or missing. For a certificate only after you said yes to Riseup | Your address, and that it is knet |
| vpngate.net | For the list of volunteers' servers, when it is old | Your address, and that it is knet |
| Free servers | When knet looks for the quickest one, and while connected | Your home address |
| The server of your file or your rented server | While connected | Your home address |
| Your provider's name lookup | To find a server that is given by name, and the services in this table | Those names |
| Cloudflare (1.1.1.1) | After connecting, then every 10 minutes while the window is open. Can be turned off | Your home address and the server's address |
| Quad9, Cloudflare, Google | To check that a server lets traffic through | The server's address |
| Cloudflare and Quad9 name lookup | With volunteers' servers. With Riseup or your own file only when its name server does not answer, or the file names none. Inside the tunnel | The names of sites, not your home address |
| Cloudflare, Google, Akamai | When you run the leak check, the speed test or "My addresses" | Your address, with and without knet |
| AdGuard's list on GitHub (adguardteam.github.io) | When you press "Update the list" for trackers | An address (the server's when knet is on), and that it is knet |
| GitHub (api.github.com) | Once a day, only if you switched on "Look for new versions" | An address (the server's when knet is on), and that it is knet |
| The machine or site you type into a tool | Port check, name lookup, trace, ping | An address of yours or of the server |

Both lists are fetched to show the countries, also before you have said yes to
Riseup or to the volunteers. No server of theirs is used before your yes.

## Platform support

| | |
| --- | --- |
| Windows 11, 64-bit | Yes |
| Windows 10, version 2004 or newer, 64-bit | Yes |
| Windows on ARM | No |
| Windows 7 and 8, 32-bit Windows, S mode | No |
| Screen readers, high contrast, Windows text size | Not yet. Windows display scaling works |
| Linux | Only the small server program for a server you rent |

The free servers are shared. 10 to 150 Mbit/s is normal, some sites refuse
their addresses, they carry IPv4 only, and they can stop on any day. Riseup and
VPN Gate did not make knet and do not answer for it.

## Troubleshooting

<details>
<summary>What you see, and what to do</summary>

| What you see | What to do |
| --- | --- |
| Hotel, train or cafe Wi-Fi does not let you in | Turn knet off. Sign in to the Wi-Fi in your browser. Turn knet on. |
| "A firewall or security program on this PC keeps knet offline." | Allow knet in that program. knet goes on by itself. |
| Port 1080 is taken | knet takes the next free one, and "What happened" says which. Programs you set up yourself need the new number. |
| The free servers do not connect | They belong to others and can be down. Press **Try again**, or pick another country. Riseup's [status page](https://riseupstatus.net) says if Riseup has trouble. |
| The speed test says it was turned away | The service behind the test refuses some addresses, those of shared servers more often. Take another server, or try again later. |
| A site refuses you or asks if you are human | Many people share a free server's address. Press **New address**, or make a rule that sends that site direct. |
| A program gets "403" from knet, or "not allowed" | knet carries a connection only when Windows names the program that made it and that program runs in your sign-in or is one of Windows' services. Everything else is turned away, such as somebody signed in over SSH, and "What happened" says so the first time. |
| Another VPN is running | Turn it off. Two VPNs at once were not tested. |
| Company or school network | knet does not work on a network that requires its own proxy. Ask whether you are allowed to use a VPN there. |

</details>

**The internet is blocked or pages do not load.** Get it back by hand, in this
order:

1. Turn knet off, or choose Quit.
2. If Home offers **Restore my connection**, press it.
3. Browsers still show errors: run `%LOCALAPPDATA%\Programs\knet\knet.exe restore`,
   or open Windows Settings, Network and internet, Proxy, and switch the manual
   proxy off.
4. Still nothing: restart the PC. A restart removes the block, the adapter and
   its routes.

More in [docs/using.md](docs/using.md#when-something-does-not-work). If that does
not help, [open an issue](https://github.com/NORTHTEKDevs/knet/issues).

## FAQ

**Is knet a VPN?** It has one, and it is more than one. The tunnel is one of
three ways a connection can go; seeing the connections, the rules, the tracker
list and the tools work around it.

**How is it different from my VPN company's app?** You see each connection and
choose per program and site, you are not tied to one company, and you can read
the source. What such an app has and knet has not: a company behind it, an
audit, a signed download, fast servers you pay for. You can use that company's
servers in knet with its WireGuard or OpenVPN file.

**How is it different from the official WireGuard and OpenVPN programs?** Those
carry tunnels, do not choose per program, and are the reference for their
protocols.
knet speaks both protocols with its own code, which nobody outside has
reviewed, and adds the rest around the tunnel. See the
[comparison](docs/comparison.md).

**Is it really free?** Yes. knet costs nothing and is free software. The free
servers belong to Riseup and to volunteers; please
[donate to Riseup](https://riseup.net/donate) if you use its servers.

**Does it work with games and video calls?** In "Browsers and most apps" some
games, apps and video calls ignore the Windows proxy setting and go out from
home. "Everything on this PC" covers them.

**Why is it written in Kryos?** knet is the first large program in
[Kryos](https://github.com/NORTHTEKDevs/kryos-lang), a language from the same
maker, and shows what the language can carry. What that means for what is
inside: [What it is written in](#what-it-is-written-in).

## What it is written in

The program is about 58,000 lines of Kryos (`src/`): the WireGuard and OpenVPN
protocols, a TCP/IP stack, the proxy, rules and name lookups, and the whole
window with its styles, layout and drawing.

Kryos's compiler is written in Kryos and
[compiles itself](https://github.com/NORTHTEKDevs/kryos-lang/blob/3ce2acf64e33bd03d55eeb88b9c1bb2a347b7557/docs/20-self-hosting.md).
knet is built with the compiler that chain starts from, which is written in
Rust, and is linked with the runtime library that compiler gives every program,
also Rust. knet needs things the runtime of Kryos 1.4.1 does not have, so
`runtime/` holds about 4,600 lines of Rust that are added to it when knet is
built:

- the ciphers and TLS of the two VPN protocols, with the libraries Kryos's
  runtime already uses (ring, rustls, RustCrypto)
- the parts Windows calls back into: the window's message loop and the Windows
  service
- UDP and a few small helpers

There is also a patch to some of Kryos's own files. All of this is meant to
move into Kryos itself, so that knet builds with an official Kryos and holds no
Rust (see [ROADMAP.md](ROADMAP.md)).

## Build it yourself

On Windows 10 or 11 (64-bit), in Git Bash, with Git, Python 3.9 or newer, Rust
(installed with rustup) and the Microsoft C++ build tools with a Windows SDK.
About 6 GB of free space, in a folder near the root of the drive (for example
C:/src/knet). No administrator is needed.

```sh
git clone https://github.com/NORTHTEKDevs/knet && cd knet
sh setup.sh      # once: checks the tools, fetches what is pinned, builds the compiler
sh package.sh    # makes dist/knet and the zip
python -u test/one.py    # the default set of tests
```

Everything that is downloaded has a fixed version and a fixed checksum. What is
fetched, how to change the program, and how to compare your build with the
published one: [docs/building.md](docs/building.md).

| Folder | What it is |
| --- | --- |
| `src/` | The program, in Kryos. One line for every file: [docs/source-map.md](docs/source-map.md) |
| `runtime/` | What knet adds to Kryos's runtime (Rust), and a patch to Kryos |
| `ui/` | The style sheet that says how the window looks, and the font |
| `linux/` | The program for a rented Linux server, its install scripts, and a Linux machine for tests |
| `pack/` | What makes the download: the installer, the pinned downloads, the zip, the licence texts, and the check of the libraries against osv.dev |
| `design/` | A web page that shows what the window shows, a stand-in for `knet.exe`, and the pictures of this page. For tests and texts only |
| `test/` | The tests |
| `docs/` | [The guides](docs/README.md) |

## More

- Guides: [using knet](docs/using.md), [who can see what](docs/privacy.md), [renting a server](docs/rented-server.md)
- Trust: [security](SECURITY.md), [how a release is checked](docs/releases.md), [signing](docs/signing.md), [comparison](docs/comparison.md)
- Inside: [architecture](docs/architecture.md), [building](docs/building.md), [tests](test/README.md), [all docs](docs/README.md)
- Project: [changelog](CHANGELOG.md), [roadmap](ROADMAP.md), [contributing](CONTRIBUTING.md), [getting help](SUPPORT.md)

Vulnerabilities go through [SECURITY.md](SECURITY.md), not public issues.

Copyright (C) 2026 [Northtek](https://northtek.io). knet is free software
under the GNU General Public License, version 3 or later ([LICENSE](LICENSE)),
with an additional permission to combine it with wintun.dll
([LICENSE-EXCEPTION.md](LICENSE-EXCEPTION.md)). The changes to Kryos in
`runtime/` are under the [Apache License 2.0](LICENSES/Apache-2.0.txt). It comes
without any warranty. See also [NOTICE](NOTICE) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

OpenVPN&reg; is a registered trademark of OpenVPN Inc. "WireGuard" and the
"WireGuard" logo are registered trademarks of Jason A. Donenfeld. knet is an
independent project, not affiliated with or endorsed by either, or by Riseup,
VPN Gate, Cloudflare, Quad9 or AdGuard. Thanks to Riseup and VPN Gate for the
free servers, to WireGuard LLC for Wintun, to Rasmus Andersson and contributors
for the Inter font, and to AdGuard for the DNS filter.

Use of a VPN is not allowed everywhere. Check the law where you are, and the
rules of the server you use.
