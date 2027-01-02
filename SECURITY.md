# Security

## Report a problem

Please do not open a public issue for a security hole.

Report it privately: on this repository, open **Security**, then **Report a vulnerability**. Say
which version of knet and of Windows you have, what you did, what happened and what you expected.
Leave out keys, pairing codes, VPN files and your own addresses.

This is a small project. No response time is promised. Fixes are named in the release notes.

## Supported versions

Only the newest release gets fixes. knet does not update itself. It tells you about a new version
only if you switch that on (Settings, "Look for new versions"). To hear about them in another way,
on GitHub choose Watch, Custom, Releases. A rented server stays on its old version until you install
it again.

## Status

**Nobody outside this project has audited knet.** It is new, written in Kryos, a young language,
with parts in Rust. Tests exist, but tests do not prove that there are no holes.

knet does not use the official WireGuard or OpenVPN programs. The basic ciphers and TLS come from
well-known libraries (rustls, ring, aws-lc and RustCrypto crates). Written for this project and not
reviewed by others:

- the WireGuard handshake and packet handling, including BLAKE2s and HChaCha20
- the OpenVPN protocol, including its certificate rules and certificate reading
- the TCP/IP stacks
- the readers for DNS, HTTP, JSON and config files
- the local proxy and the window's control interface
- the protocol between knet and your own server

What 1.0.1 added was read again inside the project, twice, by readers who had not written it. That
found the weak spots which 1.0.2 closes, one of them a way around the rule that keeps other
people's programs out of the local proxy (see the [changelog](CHANGELOG.md)). It is not an audit
from outside.

The Rust libraries inside knet 1.0.3 were checked against the advisory database at
[osv.dev](https://osv.dev) on 2027-01-02. No known hole was open. One library, rustls-pemfile, is no
longer maintained by its authors; Kryos's runtime reads certificate files with it (see
[ROADMAP.md](ROADMAP.md)). `python -I pack/advisories.py` asks the database again.

## What knet is meant to protect against

- **Your Wi-Fi and internet company** seeing which sites you visit through the tunnel, or changing
  that traffic.
- **Web pages**: they should not be able to control knet or use its local proxy.
- **Somebody else signed in to the PC at the same time**: their programs should not be able to send
  traffic through the local proxy.
- **Other Windows accounts and sandboxed programs**: they should not be able to control knet, its
  helper or its service, or read your saved keys and passwords.
- **A lost tunnel**: with "Everything on this PC" and the kill switch on, traffic is blocked instead
  of going out directly.
- **Saved secrets**: server keys, imported VPN files and logins are encrypted with Windows data
  protection for your account.

## What it does not protect against

- **Other people on the PC using the tunnel, in the ways that are left.** The local proxy turns
  away the programs of somebody else who is signed in to the PC at the same time, at the screen or
  from afar (over SSH or the like), and any connection of which Windows does not say which program
  made it. It goes by the program that made a connection: one that was handed a connection by
  another program counts as that other. It still serves Windows' own services, whoever asked them
  to fetch something. Outside a sign-in at the screen it serves nothing else, except a program that
  Windows shows to be of your own account; Windows does not show that for an account with
  administrator rights, so such a sign-in from afar is turned away even when it is yours.
  It also serves a program of another account that you started yourself inside your sign-in ("Run
  as"). With "Everything on this PC" the traffic of everybody who is signed in goes through your
  server, as the name says. The rule was tested with a stand-in for the other person at the
  screen, and in a test Windows with a second person really signed in over SSH; not yet with two
  people signed in at the screen of one PC.
- **Programs running as you.** They can read your saved secrets, change knet's settings, run
  knet.exe or alter a running knet.
- **The optional service** ("Approve once"): with it installed, such a program can also send all
  traffic of the PC through a server of its choosing, without a Windows question. Do not install it
  if that matters to you.
- **Administrators of the PC.** If Windows or an administrator ends knet's Windows part, the block
  is gone.
- **Changed files before an approval.** knet is installed in your user folder and is not signed.
  When you approve a Windows question, you trust the files there.
- **Tampered downloads.** Releases are not signed. Download only from this repository.
- **Traffic past the kill switch:** WSL and Hyper-V machines, and knet's own program, which the kill
  switch lets through.
- **Times without the kill switch:** before knet is on, after a restart, and in the other two
  choices. In "Browsers and most apps", a crash of knet returns Windows to the normal connection.
- **Whoever runs the server.** knet is not an anonymity tool.
- **Sites that recognise you** by cookies, your browser or your account.
- **Being noticed or blocked.** The tunnel is not disguised.

## Administrator rights

knet runs as an ordinary program. Administrator rights are used only for "Everything on this PC" and
spare addresses (a copy in Program Files), the optional service, two firewall rules that block
incoming connections to knet, and removing all of these.

## Of most interest

- Traffic that leaves outside the tunnel when knet says it cannot.
- Getting administrator rights through knet's helper, service or installer.
- A web page, another program of another account or a server controlling knet.
- Reading another account's saved keys.
- A crash or takeover of knet or the server program from the network.
