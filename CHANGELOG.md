# Changelog

## 1.0.3

- Somebody who is signed in to the PC from afar, over SSH or the like, can no longer use the local
  proxy. Their programs run outside any sign-in at the screen. Windows' own services run there
  too, and until now knet could not tell the two apart and served both. It now asks Windows which
  of those programs are its services, and serves only them. "What happened" says so the first time
  somebody is turned away. This holds for you too when you sign in to your own PC from afar with
  an account that has administrator rights: Windows does not show knet whose programs those are.
  "Everything on this PC" carries them, as it carries the whole PC.

## 1.0.2

Two rounds of reading what 1.0.1 added found the weak spots below. This release closes them. The
first one matters if other people sign in to your PC: take this version then.

- The local proxy tells whose a connection is by both of its addresses and both of its port
  numbers. Before, it went by the two port numbers alone. A program of somebody else signed in to
  the PC could take the same two numbers at another address of the PC (127.0.0.2 instead of
  127.0.0.1) and was then taken for knet itself or for one of your programs, so the rule of 1.0.1
  could be got around, and a rule that blocks a program too. knet's helper and its service look at
  who is at the other end of their connection in the same stricter way now.
- The local proxy turns a connection away when Windows does not say which program it belongs
  to, and when knet cannot find out its own sign-in. Before, such connections were served. "What
  happened" says so the first time.
- The local proxy goes by the program that made a connection, which is the one Windows names, also
  when that program has ended and another uses the connection. It makes sure that the program is
  older than the connection, so that a number Windows gave to a newer program is not mistaken for
  it.
- "Look for new versions": a release name with letters that are not plain ones can no longer end
  knet. Such a name is ignored.
- "Look for new versions": after a try that failed, knet waits an hour, then two, four and so on,
  up to a day. Before, it asked every hour for as long as the tries failed. A long answer from
  GitHub is read too; before, knet gave up on it.
- When another program has the port and knet tries the next ones, the setting changes only once a
  free port is found. Before, it changed with every try.

## 1.0.1

- When another program has the port knet wants, knet takes the next free one and says which.
  Before, it did not turn on.
- An OpenVPN file with no line that makes sure the other side is a server is still added, and
  "What happened" now says so.
- The speed test says when the service behind it turned an address away. Before, it said there was
  no answer.
- The local proxy serves only the programs of the Windows sign-in knet runs in, and Windows' own
  services. Before, somebody else who was signed in to the PC at the same time could send traffic
  through it.
- A new switch in Settings, "Look for new versions", off at the start. Switched on, knet asks
  GitHub once a day for the newest release, and "What happened" says when a later version is there.
  knet still never fetches or installs anything by itself.
- knet's window comes back where it stood on the screen, also when a bar at the top or the left of
  the desktop has taken room or given it back in between.
- For those who work on knet: `pack/advisories.py` asks osv.dev whether a library inside knet has a
  published security notice.

## 1.0.0

First public release.

- Free servers of Riseup and, if you say yes, of VPN Gate volunteers.
- WireGuard and OpenVPN files of other VPN services.
- Your own rented Linux server, with made-up IPv6 addresses when it has an address block for them.
- Three choices of what goes through: chosen programs, browsers and most apps, everything on the PC
  with a kill switch.
- Rules for programs and sites, and tracker blocking with the AdGuard DNS filter.
- Leak check, speed test, devices on your Wi-Fi, port check, name lookup, trace and ping.
- Its own window. Installs for one Windows account. Uninstall from Windows Settings.

Known limits: not signed, not audited, "Everything" tested in a test Windows only. See
[Before you trust it](README.md#before-you-trust-it).
