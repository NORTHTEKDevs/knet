# Ideas for later versions

Things knet 1.0.0 does not do. None of them is promised. If you want to work on one, open an issue
first, so that two people do not write the same thing.

## In Kryos itself

- Move what is in `runtime/` into Kryos: UDP, a window's message loop, support for a Windows
  service, and the ciphers of the two VPN protocols. knet then builds with an official Kryos release
  and holds no Rust.
- Read certificates and keys with rustls-pki-types. Kryos's runtime reads them with rustls-pemfile,
  which its authors no longer maintain. No hole in it is known.

## For those who work on it

- Build the tests' helper programs before the first test starts, so that a first run is as calm as
  a later one.
- A script that checks the libraries inside knet against the advisory database at
  [osv.dev](https://osv.dev), run before every release. `cargo audit` does not find knet's lock
  file, because it is part of the patch to Kryos.
- Automatic builds and tests on GitHub for every change.

## Easier to use

- Take the next free port by itself when port 1080 is taken, and say which one it took.
- Keep "the fastest" abroad by the country of the home address, not only by the country Windows is
  set to.
- Say when a new version is there. knet never looks for updates today.
- A note when an OpenVPN file does not check that the other side is a server.
- A plain sentence when the service behind the speed test refuses.

## Safer

- Serve the local proxy only to programs of the same Windows account. Today every account that is
  signed in at the same time can reach it (see [SECURITY.md](SECURITY.md)).
- Signed releases.
- A review of the code by people outside the project.
- Start `ssh` and `scp` by their full paths when a server is set up from the window.

## Wider

- Windows on ARM.
- A pass with a screen reader, and with Windows' high contrast themes.
- "Everything on this PC" tried on more everyday PCs. It was tested in a test Windows only.
- A check of each release on a second PC before it is published.
