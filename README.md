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

## Before you trust it

- **knet is new.** 1.0.0 is its first public release.
- **Nobody outside the project has audited it.** It has its own code for the WireGuard and OpenVPN
  protocols. See [SECURITY.md](SECURITY.md).
- **It is not signed.** Windows may warn you, and Smart App Control blocks it.
- **The mode "Everything on this PC" was tested in a test Windows only** (Windows Server 2025 in a
  virtual machine), not on everyday PCs.
- **It does not make you anonymous.**
- If your safety depends on a VPN (for example you are a journalist or an activist, or VPN use is
  punished where you are), use the official WireGuard or OpenVPN programs, or Tor.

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

To remove knet: Windows Settings, Apps, Installed apps, knet, Uninstall.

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

The full list is in [docs/privacy.md](docs/privacy.md).

## What knet contacts

knet has no account, sends no statistics and never looks for updates by itself.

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
| The machine or site you type into a tool | Port check, trace, ping | An address of yours or of the server |

With a rented server and "Everything on this PC" you can also pick who looks up names (Cloudflare,
Quad9 or an address you type). Links you click open in your browser.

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

In Git Bash, with Git, Python 3.9 or newer, Rust (installed with rustup) and the Microsoft C++ build
tools with the Windows SDK. You need about 6 GB of free space, and a folder near the root of the
drive (for example C:/src/knet):

```sh
git clone https://github.com/NORTHTEKDevs/knet && cd knet
sh setup.sh      # once: checks the tools, fetches what is pinned, builds the compiler
sh package.sh    # makes dist/knet and the zip
```

Details and tests: [docs/building.md](docs/building.md). How the parts fit:
[docs/architecture.md](docs/architecture.md).

## Help and contributing

- Something does not work: [what to try](docs/using.md#when-something-does-not-work), then
  [open an issue](https://github.com/NORTHTEKDevs/knet/issues).
- A security hole: report it privately, see [SECURITY.md](SECURITY.md).
- Changes: see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- What knet does not do yet: [ROADMAP.md](ROADMAP.md).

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
