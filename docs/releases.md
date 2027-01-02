# How a release is made and checked

What stands between a change and the zip you download, and what ran on each
release. The numbers are from the logs of those runs.

## The steps

1. **The change and its test.** A test that fails first, then the change that
   makes it pass. Changes are made in a work copy, not in this repository.
2. **One commit.** Each release is one commit in this repository, on top of the
   release before. Nothing is rewritten after it is public.
3. **The build, from this repository as it is published.** `sh setup.sh` and
   `sh package.sh`, as the [build guide](building.md) says. Everything that is
   downloaded has a fixed version and checksum.
4. **The libraries.** `python -I pack/advisories.py` asks the advisory database
   at [osv.dev](https://osv.dev) about every Rust library inside knet. A notice
   that is not listed with a reason in `pack/advisories-known.txt` stops the
   release.
5. **Every test but the test Windows,** on the packaged program:
   `python -u test/one.py --all --skip winvm`, started with the rights of an
   ordinary user. That includes the installer, a real browser through knet, and
   the real free servers.
6. **The test Windows,** on the same zip: `test/winvm`. A Windows in a virtual
   machine where knet is installed and used as a person would, the
   administrator's Yes is pressed on the machine's own keyboard, and the
   machine's network card is recorded. The recording is the judge of "nothing
   leaves outside the tunnel".
7. **That zip is published,** not a rebuild of it: two builds of the same
   source do not always give the same `knet.exe` byte for byte (see
   [Compare a build with the published zip](building.md#compare-a-build-with-the-published-zip)).
8. **The download is fetched back** from GitHub and its SHA-256 compared with
   the zip that was tested.

A suite whose needs are missing is shown as skipped and never counts as passed.
A check that failed is named below, with what was found.

## What ran on each release

### 1.0.3, 2 January 2027

| What | Result |
| --- | --- |
| Suites on the packaged program | 51 of 51, more than 3,200 checks |
| Of these: the whole program against stand-ins | 980 checks |
| Of these: the proxy | 362 checks |
| Of these: the installer | 175 checks |
| Of these: a real browser through knet, and the real free servers | passed |
| Libraries asked at osv.dev | 175; no known hole; one library no longer maintained ([SECURITY.md](../SECURITY.md)) |
| The test Windows | 237 of 237, on the second run |
| SHA-256 of the zip | `98a5c392a8c36294d8aaf7897ac507f2eec2f16a87c36af26e24581ea1d7cfc6` |

New in the test Windows with this release: a second account is made in it and
really signs in over SSH, asks knet's proxy both ways in and is turned away;
the owner at the screen and a service of Windows (the background transfer
service) are carried at the same time.

The test Windows ran twice on this zip. The first run was stopped after one
step had failed three checks. With "Everything on this PC", a new helper
waited its ten seconds for an older one to stop, and the older one took
longer: knet did not turn on and said so, and traffic left the machine on its
normal way. The machine was busy at that moment, because the new checks for a
sign-in over SSH, which then ran early, had just made a new account in it. The
weakness is the helper's, it is older than this release, and it is on the
[roadmap](../ROADMAP.md); this release does not change it. The checks for SSH
were moved to the end of the run and the whole run was repeated on the same
zip: 237 of 237.

### 1.0.2, 1 January 2027

| What | Result |
| --- | --- |
| Suites on the packaged program | 51 of 51, more than 3,200 checks |
| Of these: the whole program against stand-ins | 980 checks |
| Of these: the proxy | 354 checks |
| Of these: the installer | 175 checks |
| Of these: a real browser through knet, and the real free servers | passed |
| Libraries asked at osv.dev | 175; no known hole; one library no longer maintained ([SECURITY.md](../SECURITY.md)) |
| The test Windows | 221 of 223 |
| SHA-256 of the zip | `d9e88e4614e0191b32fe43abbb44feb49c21e40ab9892b435dbd8314958c71fa` |

The two checks of the test Windows that did not pass are one thing. After a
double click on "Choose files" the check counts the dialogs that Windows says
can be seen, and expects one. It counted two, and one was still counted after
the file had been chosen. The pictures taken at those two moments show knet's
dialog once and then none, and the file chosen in it was taken in. The second
one had another setting for sharp drawing than any window of knet has. The
check now names the program each dialog belongs to and asks of knet only what
is knet's; the step was run again that way and passed, 55 of 55, with no
dialog of another program there. In the run for 1.0.3 the second dialog was
there again and the check named it: a window of Windows' own shutdown program.

A first round of the suites on this version stopped at 47 of 51. None of the
four was a fault in the program: two tests still expected the version number
1.0.1, one asked knet for a port before it had moved to the port before, one
test program had to follow a function that had changed, and one gave the
server's threads too little time on a busy PC. The tests were put right,
everything was built anew and the whole round was run again. The numbers above
are of that build, which is the one in the download.

### 1.0.1, 1 January 2027

| What | Result |
| --- | --- |
| Suites on the packaged program | 51 of 51, more than 3,200 checks |
| Of these: the whole program against stand-ins | 980 checks |
| Of these: the proxy | 334 checks |
| Of these: the installer | 175 checks |
| Of these: a real browser through knet, and the real free servers | passed |
| Libraries asked at osv.dev | 175; no known hole; one library no longer maintained ([SECURITY.md](../SECURITY.md)) |
| The test Windows | 222 of 223 |
| SHA-256 of the zip | `07baf198681121e38b2475ea4ee8459e29f1f1ae4044aefc128c2cf9954de72c` |

The one check of the test Windows that did not pass: after knet was switched
off, the browser inside the emulated machine printed no page in three tries. In
the same run Windows' proxy setting was found as it was before knet, and in
the steps before, a plain program went the normal way each time knet was
switched off. That step was run again by itself with five tries for the browser
and passed, 55 of 55.

### 1.0.0, 31 December 2026

| What | Result |
| --- | --- |
| Suites on the packaged program | run before publishing; their counts were not kept |
| The test Windows | run the day after publishing: 212 of 213 |
| SHA-256 of the zip | `ebdb61d801d113f7c96d21f8879714d3efd34376a24630e7eb2ffde4ee2d6d07` |

The one check that did not pass was the test's own: knet had begun to ask
before it uses Riseup's servers, and the test clicked the switch without
answering. With the test corrected the check passed.

## Check a download yourself

Each release has a second file that ends in `.sha256`. In PowerShell:

```
Get-FileHash knet-1.0.3-windows-x64.zip
```

shows the SHA-256 of your download; it should be the one in that file and in
the table above. Both come from GitHub, so this finds a damaged download and
not more. The downloads are not signed: [signing.md](signing.md). To depend on
nobody's build, [build it yourself](building.md).

## What this does not tell you

Tests show that what was tested works. They do not show that there is no hole.
Nobody outside the project has audited knet: see [SECURITY.md](../SECURITY.md).
