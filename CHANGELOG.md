# Changelog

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
