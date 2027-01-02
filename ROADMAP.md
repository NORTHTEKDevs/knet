# Ideas for later versions

Things knet does not do yet. None of them is promised. If you want to work on one, open an issue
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
- Automatic builds and tests on GitHub for every change.

## Easier to use

- Keep "the fastest" abroad by the country of the home address, not only by the country Windows is
  set to.
- Say on Home when a new version is there. Today "What happened" says it, and only if looking for
  new versions is switched on.

## Safer

- Try the rule that keeps other people's programs out of the local proxy with two people really
  signed in at the screen of one PC. It was tested with a stand-in for that, and with a second
  person signed in over SSH in a test Windows (see [SECURITY.md](SECURITY.md)).
- Tell the user's own sign-in from afar from somebody else's when the account has administrator
  rights. Windows does not show an ordinary program whose such programs are, so knet turns both
  away; a part of knet that has those rights could ask.
- Wait longer for an older helper to stop. With "Everything on this PC", a new helper gives an older
  one ten seconds to end. On a PC that is slow or busy that can be too short: turning knet on again
  then fails and says so, and the block the older helper held is gone with it. Seen once in the test
  Windows while it was busy setting up a new account.
- Signed releases.
- A review of the code by people outside the project.
- Start `ssh` and `scp` by their full paths when a server is set up from the window.

## Wider

- Windows on ARM.
- A pass with a screen reader, and with Windows' high contrast themes.
- "Everything on this PC" tried on more everyday PCs. It was tested in a test Windows only.
- A check of each release on a second PC before it is published.
