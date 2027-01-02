# knet and the alternatives

Where knet fits, and where another program is the better choice. knet is not
the best at everything. It is a good fit when you want to **see what your
programs connect to and choose per program and site**, without an account. When
your safety depends on the tunnel, the official programs or Tor are the right
call, and this page says so.

What is said here about other programs is what we knew in January 2027. Tell us
when it is wrong: [open an issue](https://github.com/NORTHTEKDevs/knet/issues).

## At a glance

| | **knet** | An application firewall, for example [Portmaster](https://github.com/safing/portmaster) | WireGuard for Windows (official) | OpenVPN's own programs | A VPN company's app | Tor Browser |
| --- | --- | --- | --- | --- | --- | --- |
| What it is for | Seeing and steering your programs' connections, with a tunnel as one way | Seeing and blocking the connections of every program on the PC | One or more WireGuard tunnels | One or more OpenVPN tunnels | That company's servers, made easy | Browsing without being traced |
| Shows each connection with its program | Yes, for what goes through knet | Yes, for the whole PC | No | No | Rarely | No |
| A rule for each program and site | Yes: tunnel, direct or block | Yes: allow or block | No: by address ranges in the file | No: by routes in the file | Some, for programs | No |
| Sees programs that ignore the Windows proxy setting | Only with "Everything on this PC" | Yes: it works with a driver in Windows itself | Not its job | Not its job | Not its job | Not its job |
| Servers without an account | Yes: Riseup, and volunteers if you say yes | Brings no free servers; its own network is a paid extra | Brings no servers | Brings no servers | Some: RiseupVPN's own app needs none; others have a small free plan with an account | Yes: the Tor network |
| Reads WireGuard files | Yes, with its own code | No | Yes, it is the reference | No | Its own servers only | No |
| Reads OpenVPN files | Yes, with its own code | No | No | Yes, it is the reference | Its own servers only | No |
| Kill switch | With "Everything on this PC" | Not its job | Yes, as an option of a tunnel | Depends on the program and its settings | Most have one | Not its job |
| Blocks known trackers | Yes | Yes | No | No | Some | In its own way, inside the browser |
| Network tools (leak, speed, devices, ports, names, trace, ping) | Eight | No | No | No | A few have one or two | No |
| Works without administrator rights | Two of its three choices | No: it installs a driver | Installing needs them | Installing needs them | Installing usually needs them | Yes |
| Anonymity | No | No | No | No | No | Built for it; no tool can promise it |
| Reviewed by people outside | No | Open source with many users; see its own pages | Yes, widely | Yes, over many years | Varies; some publish audits | Yes, over many years |
| Signed download | No | Yes: Windows only loads a signed driver | Yes | Yes | Yes | Yes |
| Runs on | Windows 10 and 11 | Windows and Linux | Windows, and others | Many systems | Many systems | Many systems |

## When to choose each

- **knet:** you want to know what your programs talk to, send some programs or
  sites through a tunnel and others not, block trackers, and have the tools in
  the same window. You want no account and, for two of its three choices, no
  administrator rights. You accept that it is new and that nobody outside has
  audited it.
- **An application firewall such as Portmaster:** you want to see and block
  the connections of every program on the PC, whatever they do about proxy
  settings. It sits in Windows itself with a driver, which knet does not. It is
  the closest relative of knet's "see and steer" half, and the stronger one at
  blocking; knet's other half is the tunnel with servers and files.
- **The official WireGuard or OpenVPN program:** your safety depends on the
  tunnel, or you need the reference behaviour of the protocol. They do one
  thing, and many people have looked at how they do it. knet reads the same
  files, so you can use both.
- **RiseupVPN's own app:** you want Riseup's free servers with the program
  Riseup itself makes and answers for. knet uses the same servers and is not
  Riseup's.
- **Your VPN company's app:** you want that company's servers with nothing to
  set up, on every device you have, and somebody to ask when it does not work.
- **Tor Browser:** nobody should be able to tell who you are. No VPN is built
  for that, and knet is not either: whoever runs the server sees your home
  address and where you go.

## What knet does not try to be

- **Not an anonymity tool.** See above.
- **Not a firewall for the whole PC.** Rules reach the connections that go
  through knet. In "Browsers and most apps" a program that ignores the Windows
  proxy setting goes past knet, and knet does not see it. "Everything on this
  PC" covers all traffic.
- **Not a service.** There is no company server between you and the servers you
  use, no account, and nobody who can reset anything for you.
