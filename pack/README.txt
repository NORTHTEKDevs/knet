knet 1.0.1

knet is a VPN and network toolbox for Windows. It sends your internet traffic,
encrypted, to a server somewhere else, so that sites see that server's address
instead of your home address. No account and no payment.

Before you trust it
  knet is new, and nobody outside the project has audited it. It is not signed.
  It does not make you anonymous. "Everything on this PC" was tested in a test
  Windows only. If your safety depends on a VPN, use the official WireGuard or
  OpenVPN programs, or Tor.

Needs
  64-bit Windows 11, or Windows 10 version 2004 or newer, on an Intel or AMD
  processor. Not Windows on ARM.

Install
  Before unpacking: right click the zip, Properties, tick Unblock, OK.
  Unpack the whole folder. Double click "Install knet". It installs for your
  Windows account only. You get knet on the Desktop and in the Start menu.
  If Windows says it protected your PC: More info, Run anyway. With Smart App
  Control on, Windows will not run knet.
  To update, do the same with the new folder. Your settings stay.

Start
  Open knet and press the switch. The first time, knet asks whether to use the
  free servers of Riseup. After a yes, your browsers and most apps leave from
  another country. Press the switch again and everything is as before.

Free servers
  Riseup is a small non-profit that lives on donations:
  https://riseup.net/donate
  More countries come from VPN Gate, where volunteers share their computers.
  These are strangers who can see your home address and which sites you visit,
  and records are kept for weeks or months. knet asks before it uses them.
  Free servers are shared and can stop on any day. Neither Riseup nor VPN Gate
  made knet or answers for it.

Your own
  Servers: add WireGuard (.conf) or OpenVPN (.ovpn) files of another VPN
  service (you need that company's account), or set up a small Linux server you
  rent.

What goes through knet
  Chosen programs     only programs you set up yourself
  Browsers and most   knet changes the Windows proxy setting and puts it back.
  apps                Some programs ignore it, and video calls inside web pages
                      can still show your home address.
  Everything on this  all traffic. Windows asks you to say yes. It first turns
  PC                  on for one minute: press Keep if your internet works.
                      The kill switch works only here. WSL and Hyper-V machines
                      go past it. Do not use it over Remote Desktop.

Who can see what
  Your Wi-Fi and internet company see that you use a server, not which sites you
  visit through it. Whoever runs the server can see your home address and which
  sites you visit. Sites still know you by cookies and your accounts.

If the internet stops working
  1. Turn knet off, or choose Quit.
  2. If Home offers Restore my connection, press it.
  3. Browsers still show errors: Windows Settings, Network and internet, Proxy,
     switch the manual proxy off.
  4. Still nothing: restart the PC. If the block comes back, turn off "Turn on
     when it starts" and "Turn on by itself on new networks" in Settings.
  Hotel or cafe Wi-Fi: turn knet off, sign in to the Wi-Fi, turn knet on.
  Turn other VPNs off.

Remove it
  Windows Settings, Apps, Installed apps, knet, Uninstall. It asks whether your
  settings and keys should go too. If you say nothing, they stay.

Where things are
  Settings and keys   %LOCALAPPDATA%\knet
  The program         %LOCALAPPDATA%\Programs\knet

Help, source code and new versions
  https://github.com/NORTHTEKDevs/knet
  Help with every page: https://github.com/NORTHTEKDevs/knet/blob/main/docs/using.md
  Rented server: https://github.com/NORTHTEKDevs/knet/blob/main/docs/rented-server.md
  knet does not update itself. It looks for new versions only if you switch
  that on in Settings.

Licence
  Copyright (C) 2026 Northtek. GNU General Public License version 3 or later,
  with an additional permission for wintun.dll. No warranty. Source code:
  https://github.com/NORTHTEKDevs/knet

Parts made by others
  wintun.dll      Wintun by WireGuard LLC, see wintun-LICENSE.txt
  trackers.txt    AdGuard DNS filter, GPL-3.0,
                  https://github.com/AdguardTeam/AdGuardSDNSFilter
  licences.txt    the open-source parts inside the program
  LICENSE.txt, LICENSE-EXCEPTION.txt and NOTICE.txt   the licence of knet
  SOURCE.txt      where the source code of this version is

Trademarks
  OpenVPN is a registered trademark of OpenVPN Inc. "WireGuard" and the
  "WireGuard" logo are registered trademarks of Jason A. Donenfeld. knet is an
  independent project, not affiliated with or endorsed by either, or by Riseup,
  VPN Gate, Cloudflare, Quad9 or AdGuard.
