# Using knet

## The window

The pages are on the left: Home, Connections, Addresses, Servers, Rules, Tools, What happened and
Settings. Press Ctrl+K to search for a command. Ctrl+Enter turns knet on or off.

Press the switch on Home to turn knet on. The page then shows the country, the address sites see,
and who can see what. Press the switch again and your normal connection is back.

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

## Countries and free servers

Choose a country on Home or on the Servers page.

**Riseup.** The first time, knet shows a card that says who runs these servers: Riseup, a small
non-profit that lives on donations, about 60 dollars a year for each person who uses it. Choose
**Use Riseup** or **Not now**; the card has a link for donations. Until you say yes, knet uses none
of Riseup's servers. You can take the yes back in Settings, "Riseup's servers".
Its servers are in a few countries, such as the Netherlands, France, Canada and the United States.
Please [donate](https://riseup.net/donate) if you use them.

**Fastest** takes the quickest Riseup server outside your country. "Your country" is the one set in
Windows (Settings, Time and language, Language and region). If that is not where you are, pick a
country yourself.

**Volunteers' servers.** VPN Gate, a project of a university in Japan, lists computers that people
share. They add more countries, such as Japan and South Korea. They are off until you say yes.
These are strangers who can see your home address and which sites you visit. The project keeps your
address and the times for three months or more. Each volunteer's computer keeps where you went for
two weeks or more. What you type on https sites stays private. They are often slow, and many do not
answer. knet never picks them as "Fastest".

**New address** (on Home, or the N key) moves to another free server. Under "Address changes" you
can have knet do that every 10, 30 or 60 minutes. Running downloads and calls stop each time.

**When a server stops answering**, knet takes the next one. If a whole country does not answer, it
takes the fastest one that does, and Home says so. You can turn that off under Settings, "Use
another country when one does not answer".

## Files from other VPN services

For this you need an account with that company. On Servers, under "Your own", press **Choose
files**, or drop the files into the window. knet reads WireGuard files (.conf) and OpenVPN files
(.ovpn). Add one file for each country you want. Some services also need a user name and password,
and knet asks for them. These are often not the ones you sign in with.

A file holds a key to your account. knet keeps its own copy protected by Windows, so delete the
download afterwards. Commands inside a file are never run.

Some OpenVPN files have no line that makes sure the other side is a server, such as
`remote-cert-tls server`. knet adds such a file, and "What happened" says so. With it, somebody
else who has a certificate of the same service, another customer too, could pose as its server. Ask
the service for a newer file.

**Use the fastest file** tries your files and picks the quickest.

## Your own server

A small Linux server that you rent is yours alone. With a routed IPv6 block, knet can show sites a
new address for each site, for each connection, on a timer, or when you ask. The Addresses page
shows them. See [Renting a server](rented-server.md).

## Rules

On the Rules page, or with the buttons on the Connections page, choose for a program or a site:

- **Tunnel**: through the server.
- **Direct**: from your home connection. The site sees your home address.
- **Block**: it does not load.

A program rule wins over a site rule. Rules only reach programs that use knet, so with "Chosen
programs" only those.

<img src="pictures/rules.png" width="700" alt="The Rules page">

**Home network** (Settings): reach printers and other devices near you directly, or block them.

## Trackers

"Block known trackers" on the Rules page is on at the start. It stops names on a tracker list (the
AdGuard DNS filter) from loading. Now and then a page breaks because of it. Turn it off, or add a
rule for that site. **Update the list** fetches a newer list. knet does not do that by itself.

## Connections and what happened

**Connections** shows what is talking right now: program, site, route and amount. You can close a
connection, or send that program or site direct or block it next time. The list is never saved.
**What happened** lists what knet did since it started, without the sites you visited.

<img src="pictures/connections.png" width="700" alt="The Connections page">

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

## Pause

**Pause** on Home gives you your normal connection for 5 minutes, 15 minutes or an hour. Then knet
turns on again by itself. It never brings up a Windows question for this. If Windows would have to
ask, knet stays off and says so.

## New networks

When you join a Wi-Fi or cable network that knet does not know, Home says so. Choose **It is mine**
to trust it, **Turn on**, or **Not now**. Under Settings, "Turn on by itself on new networks" makes
knet turn on for every network you have not marked as trusted.

## Starting and the icon by the clock

Under Settings you can have knet start when you sign in, turn on when it starts, and keep running
when the window is closed. The icon by the clock opens knet, turns it on or off, gives a new
address, and quits. "Quit knet" at the bottom of Settings stops the tunnel and puts your normal
connection back.

Settings ends with "About": the version, the licence, and a link to the source and help.

## When something does not work

**Hotel, train or cafe Wi-Fi.** Turn knet off. Sign in to the Wi-Fi in your browser. Turn knet on.

**"A firewall or security program on this PC keeps knet offline."** Allow knet in that program.
knet goes on by itself.

**Port 1080 is taken.** When another program uses the port knet wants, knet takes the next free
one, and "What happened" says which. Settings, "Port for programs" shows it, and you can pick a
number yourself there. Programs you set up yourself need the new number.

**A program gets "403" from knet, or "not allowed".** knet carries a connection only when Windows
names the program that made it and that program runs in your sign-in, or is one of Windows'
services. Everything else is turned away: the programs of somebody else who is signed in to the PC
at the same time, at the screen or from afar over SSH, and a connection for which Windows names no
program. That holds for you too when you sign in to your own PC from afar with an account that has
administrator rights: Windows does not show knet whose programs those are. "Everything on this PC"
carries them, as it carries the whole PC. "What happened" says so the
first time.

**The speed test says it was turned away.** The service behind the test (Cloudflare) refuses some
addresses, those of shared servers more often. Take another server, or try again later.

**The free servers do not connect.** They belong to others and can be down. Press **Try again**, or
pick another country. Riseup's [status page](https://riseupstatus.net) says if Riseup has trouble.
Your own files or your own server work without them. The free servers need IPv4. Some networks and
countries block them.

**The internet is blocked or pages do not load.** Get it back by hand, in this order:

1. Turn knet off, or choose Quit.
2. If Home offers **Restore my connection**, press it.
3. Browsers still show errors: run `%LOCALAPPDATA%\Programs\knet\knet.exe restore`, or open Windows
   Settings, Network and internet, Proxy, and switch the manual proxy off.
4. Still nothing: restart the PC. A restart removes the block, the adapter and its routes. If the
   block comes back, turn off "Turn on when it starts" and "Turn on by itself on new networks".

**Another VPN is running.** Turn it off. Two VPNs at once were not tested.

**Company or school network.** knet does not work on a network that requires its own proxy. While
knet is on in "Browsers and most apps", your proxy settings are replaced, so company sites may not
open. They come back when you turn knet off. Ask whether you are allowed to use a VPN there.

**A site refuses you or asks if you are human.** Many people share a free server's address. Press
**New address**, or make a rule that sends that site direct.

**The window.** It does not work with screen readers, and it does not follow high contrast or the
Windows text size. Windows display scaling does work.

knet is made for one Windows account on each PC.

## Update

knet does not update itself. It looks for new versions only if you switch that on: Settings,
"Look for new versions", off at the start. Then it asks GitHub once a day, and "What happened" says
when a later version is there. Without it, look at the
[releases page](https://github.com/NORTHTEKDevs/knet/releases), or choose Watch, Custom, Releases
on GitHub. To update, download the new zip, tick Unblock, unpack it and double click "Install knet".
Your settings stay. If you have a rented server, [update it too](rented-server.md#update).

## Uninstall

Windows Settings, Apps, Installed apps, knet, Uninstall. It asks whether your settings, servers and
keys should be deleted too. If you say nothing, they stay. If knet has parts that need
administrator rights, Windows asks once. A rented server is not touched:
[remove it there](rented-server.md#remove-it).
