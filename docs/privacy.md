# Privacy

knet has no account and no statistics. It looks for new versions only if you switch that on. The
project runs no servers and receives nothing from your PC. The servers you use belong to others.

knet does not make you anonymous.

## Who sees what

In every choice, your Wi-Fi and internet company see that your PC talks to a server, when and how
much. Sites see the server's address for what goes through the tunnel. Sites still know you by
cookies, your browser and the accounts you sign in to.

| What goes through knet | Through the tunnel | From your home connection |
| --- | --- | --- |
| Chosen programs | Programs you set up | Everything else |
| Browsers and most apps | What follows the Windows proxy setting | Programs that ignore it, and video calls inside web pages (WebRTC) |
| Everything on this PC | All traffic of the PC | Your home network, what you set to "Direct", WSL and Hyper-V machines, and knet's own connections to servers |

What goes from home is seen by your internet company and the site as always.

| Who runs the server | What they can see |
| --- | --- |
| Riseup | Your home address and the sites you visit pass through its servers. Riseup says it does not keep your address. |
| A VPN Gate volunteer | Your home address and the sites you visit. The project keeps your address and the times for three months or more, and each volunteer's computer keeps where you went for two weeks or more. By its own rules it can give these records to police or courts. |
| Another VPN service | What that company sees. Read its privacy policy. It knows your account. |
| A company that rents you a server | It knows who you are, because you pay it, and it can see the server's traffic. |
| The practice server "This PC" | Traffic leaves from your home connection. Nothing is hidden. |

On https sites, the server's operator sees which site you visit, not what you send or read there.

## What is contacted, and when

| Who | When | What they see |
| --- | --- | --- |
| riseup.net | The server list, when it is older than 12 hours or missing. A certificate only after you said yes to Riseup, when there is none or it is about to run out | Your address, and that it is knet |
| vpngate.net | The list of volunteers' servers, when it is older than 12 hours or missing | Your address, and that it is knet |
| Free servers | knet sends a short first message or opens a connection to several, to find the quickest | Your home address |
| The server you use | While connected | Your home address |
| Your provider's name lookup | A server in a file or a rented server that is given by name, and riseup.net, vpngate.net and the other names knet itself needs | Those names |
| Cloudflare, at 1.1.1.1 | "Check what sites see": after connecting and every 10 minutes while the window is open. Through the tunnel and without it | Your home address and the server's address |
| Quad9, Cloudflare, Google | A connection is opened and closed to check that the server lets traffic through | The server's address |
| Cloudflare and Quad9 name lookup | With volunteers' servers, encrypted and inside the tunnel. With Riseup or your own file only when its name server does not answer, or the file names none: inside the tunnel | The names of sites, not your home address |
| Cloudflare, Google, Akamai | Leak check, speed test and "My addresses" | Your address, with and without knet |
| AdGuard's list on GitHub (adguardteam.github.io) | "Update the list" for trackers. While knet is on it goes through the tunnel | An address, and that it is knet |
| GitHub (api.github.com) | Once a day, for the newest release, only if you switched on "Look for new versions" (off at the start). When GitHub does not answer, again after an hour, then after two, four and so on, up to a day. While knet is on it goes through the tunnel | An address, and that it is knet |
| The machine or site you type into a tool | Port check, name lookup, trace, ping | An address of yours or of the server |

Requests to riseup.net, vpngate.net and for the tracker list say `knet/1.0.3` and the address of the project. The
check of what sites see does not name knet.

You can turn off "Check what sites see" in Settings.

Which name lookup your traffic uses: free servers and files use the name servers of that service.
When those do not answer, or a file names none, Quad9 and Cloudflare are asked through the tunnel.
With volunteers' servers, Cloudflare and Quad9 are always the ones asked, encrypted. With a rented
server, your server looks up names; in "Everything on this PC" you can choose someone else under
"Who looks up site names".

The links in the window (for example riseup.net/donate) open in your browser only when you click.

## What is stored on your PC

| Where | What |
| --- | --- |
| `%LOCALAPPDATA%\knet` | Settings, your servers, your rules, the lists of free servers, your own tracker list after an update, and small notes knet needs while it runs |
| `%LOCALAPPDATA%\Programs\knet` | The program |
| `%ProgramFiles%\knet` | A copy that runs with administrator rights, only if you used "Everything", spare addresses or "Approve once" |
| Windows registry | The entry in Installed apps, start at sign-in if you chose it, and your proxy setting while knet is on |

- Server keys and pairing secrets, files you imported, their user names and passwords, and the free
  servers' passes are encrypted with Windows data protection (DPAPI) for your Windows account.
- The other settings are plain text. That includes your rules, so the site names and program names
  you typed into rules can be read in the file.
- Networks you trust are stored as a scrambled value (a salted hash), not by name.
- knet writes no record of where you go. The list of connections and "What happened" are kept in
  memory only.
- While knet runs, a status file says whether it is on, the choice and the server's name.

Encryption for your account does not protect against programs that run as you. See
[SECURITY.md](../SECURITY.md).

Uninstall asks whether settings and keys should be deleted.

## Not covered

- Programs that ignore the Windows proxy, unless you choose "Everything".
- Video calls inside web pages, unless you choose "Everything".
- WSL and Hyper-V machines. The kill switch does not cover them.
- The time before knet is on, also after a restart.
- A crash of knet in "Browsers and most apps": Windows goes back to the normal connection.
- A harmful program on your PC.
- A network that wants to block VPNs. The tunnel is not disguised.
- IPv6 through the free servers. They carry IPv4 only.
- Other people signed in to the PC at the same time, with "Everything on this PC": their traffic
  goes through your server too. In the other two choices knet turns their programs away.
