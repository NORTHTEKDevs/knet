# Renting a server for knet

You can rent a small Linux server and use it as your own VPN server. It is yours alone. The company
charges you for it and knows who you are.

This guide was not tried with a real account at any provider. It is taken from the providers' own
pages and from knet's install script.

## What the server needs

- Debian or Ubuntu with systemd, on x86-64.
- Sign-in over SSH as root, or as a user who can use `sudo`.
- An address your PC can reach, normally a public IPv4 address.
- One open TCP port for knet: 443 unless you choose another. Open it in the provider's firewall too.
- Terms that allow you to run a VPN for yourself.

For **made-up addresses** (a new address for each site) the server also needs a **routed IPv6
block**, normally a /64 or larger:

| How the block reaches the server | What it means for knet |
| --- | --- |
| Routed: the provider sends the whole block to your server | This is what to ask for. |
| On-link: the provider's router asks for each address | The installer adds a small helper (ndppd) that answers. It is less certain. |
| One address or a handful only | No made-up addresses. The server still works, with its one address. |

Some sites treat a whole /64 as one visitor, so a /56 or /48 gives more variety.

## Where to look

Read each company's current page before you pay. None of this was tried.

- Linode (Akamai): describes a
  [routed /64 range](https://techdocs.akamai.com/cloud-computing/docs/managing-ip-addresses-on-a-compute-instance)
  that you can add to a server.
- Scaleway: its documents say the
  [whole /64 is routed to the server](https://www.scaleway.com/en/docs/instances/how-to/use-flexips/).
- BuyVM: announced a routed /48 for its servers. Check its
  [features page](https://buyvm.net/features/) and ask before you order.
- netcup: says its
  [extra /64 is routed](https://www.netcup.com/en/extensions-kvm/extra-64-ipv6-subnet-iv-nue).
  The one that comes with the server may not be.

## Set it up from knet

1. In knet, open **Servers**. Under "Your own", at "A server you rent", press **Set one up**.
2. Type the server's address, the user name (usually root) and the sign-in port (usually 22).
3. Press **Open it and install**. A terminal window opens. It copies knet to the folder
   `knet-server` on the server and runs the installer. If the server signs you in with a password,
   you type it three times. knet never sees it. This uses Windows' own `ssh` and `scp` (OpenSSH
   Client).
4. At the end the window prints a pairing code that starts with `knet1.`. Paste it into the last
   step on the same page, or under **I have a code**.

The code is a key to your server. Do not share it.

The installer makes a user `knet` without a login, puts the program in `/usr/local/bin/knet` and the
keys in `/etc/knet`, and starts a systemd service. It opens the port in ufw, firewalld or iptables
when one is active. If the server is behind the provider's address translation, it asks Cloudflare
once for the public address.

## Set it up by hand

Copy the `server` folder of the download (also in `%LOCALAPPDATA%\Programs\knet\server`) to the
server. In that folder run:

```sh
sudo sh install.sh
```

Options: `--host NAME_OR_ADDRESS`, `--port N`, `--prefix ADDRESS/LENGTH`, `--no-generate` (no
made-up addresses).

**A block you added yourself.** Without `--prefix`, the installer takes a part of the network on the
server's own interface. If your provider gave you a separate block, name it, for example:

```sh
sudo sh knet-server/install.sh --prefix 2001:db8:1:2::/64
```

The keys stay, so you do not need to pair again.

## Check that the block is routed

On the server run `sudo tcpdump -ni eth0 icmp6` (your interface may have another name). From another
computer with IPv6, ping an address of your block that nothing uses. If the ping requests arrive
without the router first asking who has that exact address, the block is routed.

In knet, the server on the Servers page says "Can make new addresses" or "Has one address only". Run
the leak check or "My addresses" to see what sites see.

## If something fails

- The installer prints one sentence that says what is wrong.
- On the server, `journalctl -u knet` shows the service's messages.
- knet cannot connect: check that the TCP port is open in the provider's firewall.

## Update

Press **Set one up** again with the same address, or copy the new `server` folder and run
`sudo sh install.sh`. Keys and settings stay.

## Remove it

On the server:

```sh
sudo sh knet-server/uninstall.sh
rm -rf knet-server
```

This removes the program, the services, the firewall rules it made and the keys. With `--keep-keys`
the keys and settings stay. Then remove the server in knet (Servers, Remove), and delete the server
at the provider so that you stop paying.
