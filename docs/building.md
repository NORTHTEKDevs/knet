# Building knet

knet is built on Windows 10 or 11 (64-bit), in Git Bash. Two commands make the program from a clean
clone. No administrator is needed.

## What you need

| | |
|---|---|
| Git with Git Bash | https://git-scm.com/download/win |
| Python 3.9 or newer, as the command `python` | https://www.python.org/downloads/ (tick "Add python.exe to PATH") |
| Rust, installed with rustup | https://rustup.rs/ |
| Visual Studio Build Tools with "Desktop development with C++" and a Windows SDK | https://visualstudio.microsoft.com/visual-cpp-build-tools/ |
| About 6 GB of free disk space | 2.4 GB in `.tools/`, 0.2 GB in `kryos/`, and Rust 1.96.0 in rustup's own folder |

The folder of the repository must not be deep: the path of its `.tools` folder can have at most 90
letters. A space in it is fine. `setup.sh` checks all of this first and names everything that is missing.

## The two commands

```
sh setup.sh
sh package.sh
```

In PowerShell, `bash` may start Linux inside Windows (WSL). Open "Git Bash" from the Start menu.

`setup.sh` fetches what comes from outside, then builds the Kryos compiler and its libraries into
`kryos/`. It writes only inside the repository, except that rustup puts its toolchain into its own folder.
A second run downloads nothing and builds only what changed.

`package.sh` builds the Linux server program and knet, fills `dist/knet` and writes
`dist/knet-<version>-windows-x64.zip` with its `.sha256`. It ends with an error when something is missing.

The first `sh setup.sh` is the long step: it builds a compiler. `sh package.sh` is much shorter.

## Start it without installing

```
dist/knet/knet.exe
```

The folder `dist/knet` is the whole program. "Install knet.cmd" in it installs it; see
[using knet](using.md).

## Change the program

After a change in `src/`, build only the program:

```
mkdir -p out
./kryos/bin/kryos.exe build . -o out/knet.exe
```

This is the plain build of the program alone, done in seconds. It is enough to see whether a change
compiles. It needs Microsoft's C++ runtime DLL (`VCRUNTIME140.dll`), which many PCs have but a fresh
Windows does not, and it has no icon and opens a console. To run your change as the whole program:

```
KNET_BUILD=debug sh package.sh
dist/knet/knet.exe
```

`KNET_BUILD=debug` uses the plain build and does everything else as usual. Run `sh package.sh` without
it before you give the result to anybody.

After a change in `runtime/`, run `sh setup.sh` again: see [runtime/README.md](../runtime/README.md).

## The Linux server program

"Set up a new rented server" copies a small program to the server. It is built on Windows with zig:
one static file for Linux x86-64. `package.sh` builds it when it is missing or older than its sources.
`KNET_LINUX=1` always builds it. `KNET_LINUX=0` leaves it alone, and then there must be one.
Its sources are `linux/server/src/main.kry` and some files of `src/`; the list is in
`linux/server/build.sh`.

## What is downloaded, and from where

| | from |
|---|---|
| Kryos, one commit | https://github.com/NORTHTEKDevs/kryos-lang |
| zig 0.17.1 (C compiler and linker) | the `ziglang` package on https://pypi.org |
| wintun 0.14.1 (the network adapter's DLL) | https://www.wintun.net |
| the AdGuard DNS filter (GPL-3.0), one version of it | https://github.com/AdguardTeam/AdGuardSDNSFilter |
| Rust 1.96.0 and its Linux target | rustup |
| Rust crates, as `Cargo.lock` of Kryos lists them | https://crates.io |

zig, wintun and the tracker list have a fixed SHA-256 in `pack/fetch.py`; the Kryos sources are fixed
by their commit and the crates by the checksums in `Cargo.lock`. Everything is kept in `.tools/`.
`KNET_TOOLS` names another folder for it. `KRYOS` names another compiler than `kryos/bin/kryos.exe`.

## When something fails

| message | what to do |
|---|---|
| `these are needed before anything is downloaded` | install what it lists, open a new Git Bash, run it again |
| `this is Linux inside Windows (WSL)` | run it in Git Bash |
| `Could not download ...` | check the internet connection and run it again. Python uses the proxy set in Windows. |
| `... is not the expected file` | run it again. If it happens again, something between you and the server changes the file. |
| `Quit the knet that runs from dist/knet` | quit it from its tray icon, run `package.sh` again |
| `A path of this PC is in what was built` | a build step kept a path of your PC in a file that would be given away. Delete `.tools/target-cross` and `.tools/target-linux` and run both commands again. |
| `The program says version ..., kryos.toml says ...` | the version stands in `kryos.toml` and in the program; make them the same |

A compile error from Rust or the C compiler is shown as it is. Running `sh setup.sh` again goes on where
it stopped.

## Compare a build with the published zip

The zip that `package.sh` writes has fixed dates and a fixed order, so the same files give the same
bytes. The program does not always come out the same: two builds of the same source in the same folder
gave a different `knet.exe` in some runs, because the Kryos compiler does not put all functions and texts
in the same order every time. The zip and its SHA-256 differ then too.

So a matching SHA-256 proves that your build is the published one, but a different SHA-256 proves
nothing. To compare, unpack both zips and compare file by file:

- `knet.exe` can differ, as said above. Its size was the same in the builds compared here.
- The Linux server program, `server/knet`, was the same in repeated builds in one folder.
- The files that are only copied (`ui/`, the texts, `wintun.dll`, `trackers.txt`, the scripts) should be
  the same.

Builds in different folders or on different PCs were not compared. Another version of Visual Studio or of
the Windows SDK can change `knet.exe` as well.

## Before a release: the libraries

```
python -I pack/advisories.py
```

asks the advisory database at [osv.dev](https://osv.dev) whether a Rust library inside knet has a
published security notice. It reads the list in `THIRD-PARTY-NOTICES.md` and sends the names and versions
of the crates, nothing else. It ends with an error when there is a notice that
`pack/advisories-known.txt` does not list with a reason. `cargo audit` cannot do this: knet's lock file is
part of the patch to Kryos. With `--lock .tools/kryos-src/compiler/Cargo.lock` it also asks about what
only the compiler is built with.

## Tests

See [test/README.md](../test/README.md).
