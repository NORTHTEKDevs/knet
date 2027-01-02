# Contributing

Problems and ideas are welcome as issues. For a larger change, open an issue before you write it.
Security holes are reported privately, see [SECURITY.md](SECURITY.md). How we treat each other here:
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

**Never post keys, pairing codes, VPN files, passwords or your own addresses**, in an issue, a pull
request, a log or a test.

## Build and test

See [docs/building.md](docs/building.md) for the tools to build, and [test/README.md](test/README.md) for
what the tests need (Node.js and `pip install -r test/requirements.txt`). Then, in Git Bash:

```sh
sh setup.sh                 # once
sh package.sh               # builds dist/knet
python test/one.py          # the tests that need no administrator, internet or virtual machine
python test/one.py --list   # lists every test and what it needs
```

Run the tests your change touches. In the pull request, say which you ran, what failed and what you
could not test.

## Rules for code

1. The simplest thing that works. Short plain names. A comment only where the reason is not obvious.
2. No emoji, no em dashes, no smart quotes. Plain hyphens and straight quotes.
3. Words on screen are plain sentences: what happened and what to do. No codes without words.
4. Never write down where the user goes: no host names, addresses or program names in any log or
   file. The live list in memory is fine.
5. Check every length that comes from outside before you use it. Every wait has a limit. Every table
   has a fixed size and a plain answer when it is full.
6. Nothing goes direct when the tunnel fails. A connection that should use the tunnel fails instead.
7. A fix comes with a test that failed before it.
8. Tests do not change the network settings of the PC they run on.

## Sign off your commits

We use the [Developer Certificate of Origin](https://developercertificate.org). It says that you
wrote the change, or have the right to send it under the project's licence. Add a line to each
commit with `git commit -s`:

```
Signed-off-by: Your Name <you@example.com>
```

## Licence of contributions

Your contribution is under the licence of the files you change: GPL-3.0-or-later with the
[additional permission](LICENSE-EXCEPTION.md), or Apache-2.0 for `runtime/`.

By contributing you also agree that Northtek may license your contribution under other terms.
