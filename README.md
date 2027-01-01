# knet

A VPN and network toolbox for Windows. One program with a window of its own.

A VPN sends your internet traffic, encrypted, to a server somewhere else. Sites then see that
server's address instead of the address of your home. Press the switch in knet and a few seconds
later your browsers and most apps come out in another country.

**Nobody needs an account for knet, and you pay nothing for it or for the free servers.** Only if you
want to use the servers of another VPN company do you need that company's account.

**[Download](https://github.com/NORTHTEKDevs/knet/releases/latest)** |
[How to use it](docs/using.md) |
[Who can see what](docs/privacy.md) |
[Build it yourself](#build-it-yourself)

knet is written in [Kryos](https://github.com/NORTHTEKDevs/kryos-lang). What it adds to Kryos's
runtime is Rust: see [What it is written in](#what-it-is-written-in).

<img src="docs/pictures/home.png" width="820" alt="The knet window, switched on, with a server in the Netherlands">

## Contents

For everybody:

- [Before you trust it](#before-you-trust-it)
- [What it does](#what-it-does)
- [Install](#install)
- [Update and remove](#update-and-remove)
- [The window](#the-window)
- [What goes through knet](#what-goes-through-knet)
- [Servers](#servers)
- [Rules and trackers](#rules-and-trackers)
- [Tools](#tools)
- [Every day](#every-day)
- [When something does not work](#when-something-does-not-work)
- [What it does not hide](#what-it-does-not-hide)
- [What knet contacts](#what-knet-contacts)
- [What is stored on your PC](#what-is-stored-on-your-pc)

For those who want to look inside:

- [How it works](#how-it-works)
- [What it is written in](#what-it-is-written-in)
- [Build it yourself](#build-it-yourself)
- [Tests](#tests)
- [What is in the repository](#what-is-in-the-repository)
- [More to read](#more-to-read)
- [Help and contributing](#help-and-contributing)
- [Licence](#licence)

## Before you trust it

- **knet is new.** Its first public release, 1.0.0, was on 31 December 2026.
- **Nobody outside the project has audited it.** It has its own code for the WireGuard and OpenVPN
  protocols. See [SECURITY.md](SECURITY.md).
- **It is not signed.** Windows may warn you, and Smart App Control blocks it.
- **The mode "Everything on this PC" was tested in a test Windows only** (Windows Server 2025 in a
  virtual machine), not on everyday PCs.
- **It does not make you anonymous.**
- If your safety depends on a VPN (for example you are a journalist or an activist, or VPN use is
  punished where you are), use the official WireGuard or OpenVPN programs, or Tor.

## What it does

- **Free servers.** Those of [Riseup](https://riseup.net), a small non-profit that lives on
  [donations](https://riseup.net/donate). knet asks before the first use. More countries come from
  VPN Gate, where volunteers share their computers. These are strangers, so they stay off until you
  say yes.
- **Files from other VPN services.** WireGuard (.conf) and OpenVPN&reg; (.ovpn) files.
- **Your own server.** A small Linux server you rent. With the right kind of address block, sites
  can see a new IPv6 address for each site. The [guide](docs/rented-server.md) has not been tried
  with a real account at any provider.
- **You choose what goes through.** Chosen programs, browsers and most apps, or everything on the
  PC with a kill switch (if the connection to the server drops, traffic stops instead of going out
  from home).
- **Rules** for each program and site, and a list of trackers to block.
- **Tools.** Leak check, speed test, devices on your Wi-Fi, port check, name lookup, trace, ping.

The free servers are shared. 10 to 150 Mbit/s is normal, some sites refuse their addresses, they
carry IPv4 only, and they can stop on any day. Riseup and VPN Gate did not make knet and do not
answer for it.

<p>
<img src="docs/pictures/servers.png" width="49%" alt="Choosing a country on the Servers page">
<img src="docs/pictures/check.png" width="49%" alt="The leak check on the Tools page">
</p>

## Install

You need 64-bit Windows 11, or Windows 10 version 2004 or newer, on an Intel or AMD processor.
Windows 7 and 8, 32-bit Windows, S mode and Windows on ARM are not supported.

1. Download the knet zip from the [latest release](https://github.com/NORTHTEKDevs/knet/releases/latest).
2. Right click the zip, choose Properties, tick **Unblock**, press OK.
3. Unpack the whole zip: right click it and choose **Extract All**.
4. Double click **Install knet**. It installs for your Windows account only and does not ask for
   administrator rights.
5. Open knet and press the switch. The first time, knet asks whether to use the free servers of
   Riseup. Choose **Use Riseup**.

If Windows says it protected your PC, choose **More info**, then **Run anyway**. If Smart App
Control is on (Windows Security, App and browser control), Windows will not run knet, and there is
no way to allow just this one program. We do not suggest turning that protection off for knet.

**Check the download.** Each release has a second file that ends in `.sha256`. It holds the SHA-256
of the zip. In PowerShell this shows the SHA-256 of your download:

```
Get-FileHash knet-1.0.1-windows-x64.zip
```

Both files come from the same page, so this finds a damaged download. It does not prove who made
the release.

## Update and remove

knet does not update itself. It looks for new versions only if you switch that on: Settings,
"Look for new versions", off at the start. Then it asks GitHub once a day, and "What happened" says
when a later version is there. Without it, look at the
[releases page](https://github.com/NORTHTEKDevs/knet/releases), or choose Watch, Custom, Releases
on GitHub. To update, download the new zip, tick Unblock, unpack it and double click "Install knet".
Your settings stay. If you have a rented server, [update it too](docs/rented-server.md#update).

To remove knet: Windows Settings, Apps, Installed apps, knet, Uninstall. It asks whether your
settings, servers and keys should be deleted too. If you say nothing, they stay. A rented server is
not touched: [remove it there](docs/rented-server.md#remove-it).

## The window

The pages are on the left.

| Page | What is on it |
| --- | --- |
| Home | The switch, the country, the address sites see, who can see what, what goes through, pause and "New address" |
| Connections | What is talking right now: program, site, route and amount. You can close a connection, or send that program or site direct or block it next time. The list is never saved |
| Addresses | The address sites see, and what they would see without knet. With a server that has an address block: the addresses knet makes up, and when they change |
| Servers | Countries, the free servers, your own files, your own server |
| Rules | What each program and site may do, and the tracker list |
| Tools | Leak check, speed test and the other [tools](#tools) |
| What happened | What knet did since it started, without the sites you visited |
| Settings | Kill switch, port, starting, looking for new versions, home network, Riseup's servers, Windows approval. It ends with "About": the version, the licence, and a link to the source and help |

| Key | What it does |
| --- | --- |
| Ctrl+Enter | Turns knet on or off |
| Ctrl+K | Search for a command |
| N | New address |

Press the switch on Home to turn knet on. The page then shows the country, the address sites see,
and who can see what. Press the switch again and your normal connection is back.

The window does not work with screen readers, and it does not follow high contrast or the Windows
text size. Windows display scaling does work.

## What goes through knet

Choose this on Home under "What goes through".

| Choice | What it does |
| --- | --- |
| Chosen programs | Only programs you set up yourself. Everything else goes out from home. |
| Browsers and most apps | Everything that follows the Windows proxy setting. This is the choice at the start. Some games, apps and video calls ignore it. |
| Everything on this PC | All traffic, through a network adapter. Windows asks you to say yes. |

**Chosen programs.** In the program, look for its network or proxy settings. Choose SOCKS5 or HTTP
and use address 127.0.0.1, port 1080. Home has a button that copies this.

**Everything on this PC.** The first time, it turns on for one minute on trial. Press **Keep** if
your internet works. Press **Go back now** if not. If you do nothing, it goes back by itself. Do
not choose "Everything" on a computer you reach over Remote Desktop from another network.

**Kill switch** (Settings, on at the start). It works with "Everything" only. If the tunnel drops,
traffic stops instead of going out from home. Your home network and what you set to go direct are
still allowed. With the kill switch off, your normal connection comes back after 10 seconds without
the tunnel. WSL and Hyper-V machines go past the kill switch.

**Approve once.** You can let knet install a small Windows service, with one yes. After that
"Everything" starts without a question. Know this first: a harmful program running under your
account could then use it too, without a question. Uninstalling knet removes it. You can also
remove it in Settings, "Windows approval", **Remove**.

In the other two choices there is no kill switch. If the tunnel drops while knet is on, what uses
knet stops loading. If knet itself ends or crashes, Windows goes back to your normal connection.
Nothing is blocked before you turn knet on, also not after a restart.

## Servers

Choose a country on Home or on the Servers page.

**Riseup.** The first time, knet shows a card that says who runs these servers. Choose **Use
Riseup** or **Not now**. Until you say yes, knet uses none of Riseup's servers. You can take the yes
back in Settings, "Riseup's servers". Its servers are in a few countries, such as the Netherlands,
France, Canada and the United States. Please [donate](https://riseup.net/donate) if you use them.

**Fastest** takes the quickest Riseup server outside your country. "Your country" is the one set in
Windows (Settings, Time and language, Language and region). If that is not where you are, pick a
country yourself.

**Volunteers' servers.** VPN Gate, a project of a university in Japan, lists computers that people
share. They add more countries, such as Japan and South Korea. They are off until you say yes.
These are strangers who can see your home address and which sites you visit. What you type on https
sites stays private. They are often slow, and many do not answer. knet never picks them as
"Fastest".

**New address** (on Home, or the N key) moves to another free server. Under "Address changes" you
can have knet do that every 10, 30 or 60 minutes. Running downloads and calls stop each time.

**When a server stops answering**, knet takes the next one. If a whole country does not answer, it
takes the fastest one that does, and Home says so. You can turn that off under Settings, "Use
another country when one does not answer".

**Files from other VPN services.** For this you need an account with that company. On Servers,
under "Your own", press **Choose files**, or drop the files into the window. Add one file for each
country you want. Some services also need a user name and password, and knet asks for them. A file
holds a key to your account. knet keeps its own copy protected by Windows, so delete the download
afterwards. Commands inside a file are never run. When an OpenVPN file has no line that makes sure
the other side is a server, knet adds it and says so in "What happened": ask the service for a newer
file. **Use the fastest file** tries your files and picks the quickest.

**Your own server.** A small Linux server that you rent is yours alone. knet can set it up from the
window. With a routed IPv6 block, knet can show sites a new address for each site, for each
connection, on a timer, or when you ask. See [Renting a server](docs/rented-server.md).

## Rules and trackers

On the Rules page, or with the buttons on the Connections page, choose for a program or a site:

- **Tunnel**: through the server.
- **Direct**: from your home connection. The site sees your home address.
- **Block**: it does not load.

A program rule wins over a site rule. Rules only reach programs that use knet, so with "Chosen
programs" only those.

**Home network** (Settings): reach printers and other devices near you directly, or block them.

**Trackers.** "Block known trackers" on the Rules page is on at the start. It stops names on a
tracker list (the AdGuard DNS filter) from loading. Now and then a page breaks because of it. Turn
it off, or add a rule for that site. **Update the list** fetches a newer list. knet does not do
that by itself.

<img src="docs/pictures/rules.png" width="700" alt="The Rules page">

## Tools

Nothing runs until you press the button.

| Tool | What it does |
| --- | --- |
| Leak check | Looks for your home address showing through. |
| Speed test | Measures with and without the tunnel. It uses some data. |
| My addresses | Asks a web service five times which address it sees. |
| Devices on my Wi-Fi | Lists what answers on your home network. |
| Open doors on a machine (port check) | Sees which ports on a machine answer. Only check machines you are allowed to. |
| Look up a name (DNS) | Turns a name into addresses. |
| Stops on the way (trace) | Shows the path to a site. |
| Time to reach a site (ping) | Shows how fast a site answers. |

## Every day

**Pause** on Home gives you your normal connection for 5 minutes, 15 minutes or an hour. Then knet
turns on again by itself. It never brings up a Windows question for this. If Windows would have to
ask, knet stays off and says so.

**New networks.** When you join a Wi-Fi or cable network that knet does not know, Home says so.
Choose **It is mine** to trust it, **Turn on**, or **Not now**. Under Settings, "Turn on by itself
on new networks" makes knet turn on for every network you have not marked as trusted.

**Starting and the icon by the clock.** Under Settings you can have knet start when you sign in,
turn on when it starts, and keep running when the window is closed. The icon by the clock opens
knet, turns it on or off, gives a new address, and quits. "Quit knet" at the bottom of Settings
stops the tunnel and puts your normal connection back.

knet is made for one Windows account on each PC.

## When something does not work

| What you see | What to do |
| --- | --- |
| Hotel, train or cafe Wi-Fi does not let you in | Turn knet off. Sign in to the Wi-Fi in your browser. Turn knet on. |
| "A firewall or security program on this PC keeps knet offline." | Allow knet in that program. knet goes on by itself. |
| Port 1080 is taken | When another program uses the port knet wants, knet takes the next free one, and "What happened" says which. Programs you set up yourself need the new number. You can pick a number yourself under Settings, "Port for programs". |
| The speed test says it was turned away | The service behind the test (Cloudflare) refuses some addresses, those of shared servers more often. Take another server, or try again later. |
| The free servers do not connect | They belong to others and can be down. Press **Try again**, or pick another country. Riseup's [status page](https://riseupstatus.net) says if Riseup has trouble. The free servers need IPv4, and some networks and countries block them. |
| A site refuses you or asks if you are human | Many people share a free server's address. Press **New address**, or make a rule that sends that site direct. |
| Another VPN is running | Turn it off. Two VPNs at once were not tested. |
| Company or school network | knet does not work on a network that requires its own proxy. Ask whether you are allowed to use a VPN there. |

**The internet is blocked or pages do not load.** Get it back by hand, in this order:

1. Turn knet off, or choose Quit.
2. If Home offers **Restore my connection**, press it.
3. Browsers still show errors: run `%LOCALAPPDATA%\Programs\knet\knet.exe restore`, or open Windows
   Settings, Network and internet, Proxy, and switch the manual proxy off.
4. Still nothing: restart the PC. A restart removes the block, the adapter and its routes. If the
   block comes back, turn off "Turn on when it starts" and "Turn on by itself on new networks".

More in [docs/using.md](docs/using.md#when-something-does-not-work). If that does not help,
[open an issue](https://github.com/NORTHTEKDevs/knet/issues).

## What it does not hide

Your Wi-Fi and internet company see that you use a server, when and how much. They do not see
which sites you visit through the tunnel.

- **Whoever runs the server sees your home address and which sites you visit.** Riseup says it does
  not keep your address. VPN Gate keeps your address and the times for three months or more, and
  each volunteer's computer keeps where you went for two weeks or more. A company that rents you a
  server knows who you are.
- **"Browsers and most apps" does not cover video calls inside web pages, or programs that ignore
  the Windows proxy setting.** Those go out from home and can show your home address.
- **Sites still know you** by cookies, your browser and the accounts you sign in to.
- **The kill switch works with "Everything" only.** WSL and Hyper-V machines go past it.
- **The tunnel is not disguised** from a network that wants to block VPNs.
- **"Everything on this PC" is the whole PC.** The traffic of other people who are signed in at the
  same time goes through your server too. In the other two choices knet turns their programs away.

The full list is in [docs/privacy.md](docs/privacy.md).

## What knet contacts

knet has no account and sends no statistics. It looks for new versions only if you switch that on.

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
| The machine or site you type into a tool | Port check, trace, ping | An address of yours or of the server |

With a rented server and "Everything on this PC" you can also pick who looks up names (Cloudflare,
Quad9 or an address you type). Links you click open in your browser.

## What is stored on your PC

| Where | What |
| --- | --- |
| `%LOCALAPPDATA%\knet` | Settings, your servers, your rules, the lists of free servers, your own tracker list after an update, and small notes knet needs while it runs |
| `%LOCALAPPDATA%\Programs\knet` | The program |
| `%ProgramFiles%\knet` | A copy that runs with administrator rights, only if you used "Everything", spare addresses or "Approve once" |
| Windows registry | The entry in Installed apps, start at sign-in if you chose it, and your proxy setting while knet is on |

- Server keys and pairing secrets, files you imported, their user names and passwords, and the free
  servers' passes are encrypted with Windows data protection (DPAPI) for your Windows account. That
  does not protect against programs that run as you.
- The other settings are plain text. That includes your rules, so the site names and program names
  you typed into rules can be read in the file.
- Networks you trust are stored as a scrambled value (a salted hash), not by name.
- knet writes no record of where you go. The list of connections and "What happened" are kept in
  memory only.

## How it works

1. knet is one ordinary program, written in [Kryos](https://github.com/NORTHTEKDevs/kryos-lang).
   It draws its own window. There is no browser inside.
2. It opens an encrypted tunnel to a server: WireGuard, OpenVPN, or TLS 1.3 to your own server.
3. Programs reach the tunnel through a proxy on your PC (127.0.0.1, port 1080). In "Browsers and
   most apps", knet sets the Windows proxy setting to it and puts your setting back afterwards.
4. "Everything on this PC" adds a network adapter (Wintun) and a kill switch. That needs
   administrator rights, so Windows asks you.
5. You can switch it off at any time, from the window or the icon by the clock, or pause it for a
   while on the Home page.

The one file `knet.exe` runs as several processes, so that a fault in one part cannot touch the
others and only one small part has administrator rights.

| Process | Rights | What it does |
| --- | --- | --- |
| main | yours | the switch, the local proxy, the icon by the clock, and what the window asks |
| window | yours | draws the window |
| watch | yours | puts the Windows proxy back when the main process ends without doing it |
| tunnel | yours | one WireGuard or OpenVPN tunnel |
| helper | administrator | kill switch, adapter, routes and name servers. Only for "Everything" and spare addresses |
| packet process | started by the helper | turns the adapter's packets into connections. After it has opened the adapter it gives up its privileges |

With administrator rights the helper runs only from `%ProgramFiles%\knet`, where other programs of
yours cannot swap the file. It takes a fixed set of words: no path, command or registry name ever
comes in from outside.

Commands for people and scripts:

| Command | What it does |
| --- | --- |
| `knet` | Opens knet |
| `knet --background` | Starts it without the window |
| `knet restore` | Puts the Windows proxy back after a crash |
| `knet setup`, `knet server` | For a rented server: see [docs/rented-server.md](docs/rented-server.md) |

All of it, with the reasons: [docs/architecture.md](docs/architecture.md).

## What it is written in

The program is about 58,000 lines of Kryos (`src/`): the WireGuard and OpenVPN protocols, a TCP/IP
stack, the proxy, rules and name lookups, and the whole window with its styles, layout and drawing.

Kryos's compiler is written in Kryos and
[compiles itself](https://github.com/NORTHTEKDevs/kryos-lang/blob/3ce2acf64e33bd03d55eeb88b9c1bb2a347b7557/docs/20-self-hosting.md).
knet is built with the compiler that chain starts from, which is written in Rust, and is linked
with the runtime library that compiler gives every program, also Rust. knet needs things the
runtime of Kryos 1.4.1 does not have, so `runtime/` holds about 4,600 lines of Rust that are added
to it when knet is built:

- the ciphers and TLS of the two VPN protocols, with the libraries Kryos's runtime already uses
  (ring, rustls, RustCrypto)
- the parts Windows calls back into: the window's message loop and the Windows service
- UDP and a few small helpers

There is also a patch to some of Kryos's own files. All of this is meant to move into Kryos itself,
so that knet builds with an official Kryos and holds no Rust (see [ROADMAP.md](ROADMAP.md)).

## Build it yourself

On Windows 10 or 11 (64-bit), in Git Bash. No administrator is needed.

| You need | Where from |
| --- | --- |
| Git with Git Bash | https://git-scm.com/download/win |
| Python 3.9 or newer, as the command `python` | https://www.python.org/downloads/ (tick "Add python.exe to PATH") |
| Rust, installed with rustup | https://rustup.rs/ |
| Visual Studio Build Tools with "Desktop development with C++" and a Windows SDK | https://visualstudio.microsoft.com/visual-cpp-build-tools/ |
| About 6 GB of free disk space | |

Put the folder near the root of the drive (for example C:/src/knet): the path of its `.tools`
folder can have at most 90 letters.

```sh
git clone https://github.com/NORTHTEKDevs/knet && cd knet
sh setup.sh      # once: checks the tools, fetches what is pinned, builds the compiler
sh package.sh    # makes dist/knet and the zip
```

The first `sh setup.sh` is the long step: it builds a compiler. A second run downloads nothing and
builds only what changed. `sh package.sh` is much shorter. It fills `dist/knet`, which is the whole
program, and writes `dist/knet-<version>-windows-x64.zip` with its `.sha256`.

```sh
dist/knet/knet.exe                               # start it without installing
./kryos/bin/kryos.exe build . -o out/knet.exe    # after a change in src/: does it compile?
KNET_BUILD=debug sh package.sh                   # your change as the whole program, with that plain build
```

**What is downloaded.** Everything has a fixed version, and all of it is kept in `.tools/`.

| What | From | Fixed by |
| --- | --- | --- |
| Kryos, one commit | https://github.com/NORTHTEKDevs/kryos-lang | the commit |
| zig 0.17.1 (C compiler and linker) | the `ziglang` package on https://pypi.org | SHA-256 in `pack/fetch.py` |
| wintun 0.14.1 (the network adapter's DLL) | https://www.wintun.net | SHA-256 in `pack/fetch.py` |
| The AdGuard DNS filter, one version of it | https://github.com/AdguardTeam/AdGuardSDNSFilter | SHA-256 in `pack/fetch.py` |
| Rust 1.96.0 and its Linux target | rustup | `rust-toolchain.toml` |
| Rust crates | https://crates.io | the checksums in Kryos's `Cargo.lock` |

**Is your build the published one?** The zip has fixed dates and a fixed order, so the same files
give the same bytes. But `knet.exe` does not always come out the same, because the Kryos compiler
does not put all functions and texts in the same order every time. So a matching SHA-256 proves
that your build is the published one, and a different SHA-256 proves nothing. How to compare file
by file: [docs/building.md](docs/building.md#compare-a-build-with-the-published-zip).

Everything else about building, and what to do when a step fails:
[docs/building.md](docs/building.md).

## Tests

Build knet first. Then one command runs the tests:

```
python -u test/one.py                  the default set
python -u test/one.py --all            everything
python -u test/one.py --only far,ovpn  some suites
python -u test/one.py --list           the suites, what each needs, rough minutes
```

The default set needs no administrator, no virtual machine and no packaged program, and its tests
reach no server on the internet. A suite whose needs are missing is shown as SKIPPED with the
reason. It never counts as passed.

| What is tested | How |
| --- | --- |
| The protocols | WireGuard against BoringTun, OpenVPN against a small VPN service written for the tests, and the protocol to your own server |
| Proxy, rules, name lookups, the local API, the TCP/IP stack | Against stand-ins on this PC. `127.77.0.0/16` plays the internet |
| The Windows part with administrator rights | Dry: every call it would make is written down and compared with a list. A second script breaks a copy of the code and checks that the tests notice |
| The window | Driven without showing it, and measured against a web page that shows the same things: texts, layout and painting |
| The installer, real web sites, the real free servers | With `--all`, on the packaged program |
| "Everything on this PC", the kill switch and the service | With `--all`, in a test Windows (QEMU) where the administrator's Yes is really pressed and the machine's network card is recorded. About 90 minutes |

The suites one by one, and what each needs: [test/README.md](test/README.md).

## What is in the repository

| Folder or file | What it is |
| --- | --- |
| `src/` | The program, in Kryos. One line for every file: [docs/source-map.md](docs/source-map.md) |
| `runtime/` | What knet adds to Kryos's runtime (Rust), and a patch to Kryos: [runtime/README.md](runtime/README.md) |
| `ui/` | The style sheet that says how the window looks, and the font |
| `linux/` | The program for a rented Linux server: how it is built, its install and uninstall scripts, and a Linux machine for tests |
| `pack/` | What makes the download: the installer, the pinned downloads, the zip, the licence texts, the check that no path of the build PC is in what was built, and the check of the libraries against [osv.dev](https://osv.dev) |
| `design/` | A web page that shows what the window shows, and a stand-in for `knet.exe`. For tests only: [design/README.md](design/README.md) |
| `test/` | The tests |
| `tools/` | The script that writes the table of device makers |
| `docs/` | The guides below |
| `setup.sh`, `package.sh` | The two build commands |
| `kryos.toml` | The name and the version |
| `rust-toolchain.toml` | The Rust version the build uses |

Made by the build and not in the repository: `.tools/` (downloads and build folders), `kryos/` (the
compiler), `dist/` (the program and the zip).

## More to read

| For | Page |
| --- | --- |
| Using knet, page by page | [docs/using.md](docs/using.md) |
| Who can see what, and what is stored | [docs/privacy.md](docs/privacy.md) |
| Renting and setting up your own server | [docs/rented-server.md](docs/rented-server.md) |
| What knet protects against, what not, and how to report a hole | [SECURITY.md](SECURITY.md) |
| Building | [docs/building.md](docs/building.md) |
| Tests | [test/README.md](test/README.md) |
| How the parts fit | [docs/architecture.md](docs/architecture.md) |
| Every source file | [docs/source-map.md](docs/source-map.md) |
| How the window draws itself | [docs/window.md](docs/window.md) |
| What to know before calling a module | [docs/calling.md](docs/calling.md) |
| Pitfalls of the Kryos language | [docs/kryos-notes.md](docs/kryos-notes.md) |
| What changed in each version | [CHANGELOG.md](CHANGELOG.md) |
| What knet does not do yet | [ROADMAP.md](ROADMAP.md) |

## Help and contributing

- Something does not work: [what to try](#when-something-does-not-work), then
  [open an issue](https://github.com/NORTHTEKDevs/knet/issues).
- A security hole: report it privately, see [SECURITY.md](SECURITY.md).
- Changes: see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- What knet does not do yet: [ROADMAP.md](ROADMAP.md). If you want to work on one of those, open an
  issue first, so that two people do not write the same thing.

Use of a VPN is not allowed everywhere. Check the law where you are, and the rules of the server
you use.

## Licence

Copyright (C) 2026 Northtek. knet is free software under the GNU General Public License, version 3
or later ([LICENSE](LICENSE)), with an additional permission to combine it with wintun.dll
([LICENSE-EXCEPTION.md](LICENSE-EXCEPTION.md)). The changes to Kryos in `runtime/` are under the
[Apache License 2.0](LICENSES/Apache-2.0.txt). It comes without any warranty. See also [NOTICE](NOTICE) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Trademarks

OpenVPN&reg; is a registered trademark of OpenVPN Inc. "WireGuard" and the "WireGuard" logo are
registered trademarks of Jason A. Donenfeld. knet is an independent project, not affiliated with or
endorsed by either, or by Riseup, VPN Gate, Cloudflare, Quad9 or AdGuard.

## Credits

Riseup and VPN Gate for the free servers. Wintun by WireGuard LLC. The Inter font by Rasmus
Andersson and contributors. The AdGuard DNS filter. Kryos, musl libc and the Rust libraries named
in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
