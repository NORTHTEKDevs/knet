# Kryos' compiler and runtime as knet needs them

knet is written in Kryos (https://github.com/NORTHTEKDevs/kryos-lang). It is built with Kryos 1.4.1,
commit `3ce2acf64e33bd03d55eeb88b9c1bb2a347b7557`, plus what is in this folder. `sh setup.sh` fetches
that commit, puts these changes on it in `.tools/kryos-src` and builds the compiler and the libraries
into `kryos/`. There is nothing to do by hand.

Everything in this folder is under the Apache License 2.0, like Kryos itself
(`LICENSES/Apache-2.0.txt`). The patch changes files of Kryos; the other files are new.

| | |
|---|---|
| `kryos-1.4.1.patch` | the changes to files that Kryos already has: memory and threads that do not grow, TCP and TLS that can be read and written at the same time, building for Linux from Windows, the functions of the new files made known to the compiler, and newer versions of libraries that had security notices (`Cargo.toml`, `Cargo.lock`) |
| `src/addr.rs` | addresses |
| `src/mem.rs` | memory |
| `src/msgwin.rs` | a window that only takes messages |
| `src/udp.rs` | UDP |
| `src/window.rs` | the window's message loop: Windows calls it, Kryos takes the events out |
| `src/service.rs` | the Windows service |
| `src/wg.rs` | WireGuard's ciphers and packets |
| `src/ovpn.rs` | OpenVPN's TLS, keys and packets |
| `tests/` | tests of the runtime. `tests/certs/` makes their certificates and keys when they run |

The files in `src/` and `tests/` go to `compiler/crates/kryos-stdlib-native/`.

## Changing something

Edit a file in `src/` or `tests/` and run `sh setup.sh` again. It copies what differs and builds only
what that touches. For a change to a file Kryos already has, edit it in `.tools/kryos-src`, then write
the patch anew, at the top of that folder:

```
git diff --full-index -- . > ../../runtime/kryos-1.4.1.patch
```

`git diff` leaves the new files out, so they stay here as files and nowhere else. The patch is kept byte
for byte (`.gitattributes`); `setup.sh` needs its LF line ends.

## Tests

After `sh setup.sh`, in Git Bash, at the top of the repository:

```
export CARGO_HOME="$PWD/.tools/cargo-home"
cd .tools/kryos-src/compiler
CARGO_TARGET_DIR=../../target-test cargo test --release --locked -p kryos-stdlib-native
```

They use only 127.0.0.1. `test/wg/run.sh` and `test/ovpn/run.sh` run the tests of `wg.rs`, `window.rs`
and `ovpn.rs` along with their own.
