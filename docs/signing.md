# Signing

**knet's downloads are not signed.** This page says what that means, what you
can check instead, and what is planned.

## What Windows does

- **SmartScreen** may say that it protected your PC. Choose **More info**, then
  **Run anyway**, if you decided to trust the download.
- **Smart App Control,** when it is on, does not run unsigned programs it does
  not know, and has no way to allow just one. knet does not run then. We do not
  suggest turning that protection off for knet.
- **Security programs** can hold back a program nobody has seen before. knet
  says so when something on the PC keeps it offline.

A signature would tell Windows who made the file and that nobody changed it on
the way. It would not say that the program is safe.

## Why it is not signed

A certificate that Windows trusts for signing programs costs money every year,
or it comes from a programme that signs open source projects for free and first
wants to see builds that a machine makes from the public source. knet has
neither yet: it is free, it has no income, and its builds are still made on one
PC.

## What you can check instead

- **The SHA-256 of the zip,** against the `.sha256` file of the release and the
  table in [releases.md](releases.md). This finds a damaged download. It does
  not prove who made it, because both come from the same place.
- **The source.** Every release is one commit of this repository, and the two
  commands of the [build guide](building.md) make the program from it. That
  guide also says how to compare your build with the published zip, file by
  file.
- **What is inside.** [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) names
  every part made by others, with its version.

## Who may sign, and what

This is the policy for the day a certificate exists. It is short on purpose.

- **What is signed:** `knet.exe`, as the release workflow of this repository
  built it from a tag. Nothing built elsewhere, and nothing that is not in this
  repository. `wintun.dll` is signed by its maker, WireGuard LLC, and is shipped
  unchanged.
- **Who:** the project has one maintainer, NORTHTEKDevs, who writes the
  changes, looks at what others send, and approves a release. A release is
  approved after the tests of [releases.md](releases.md) have passed on the
  very zip that is published.
- **Where the key is:** never in this repository and never on a contributor's
  PC. The workflow reads it from the repository's secrets, or a signing service
  keeps it.
- **What the program sends:** no statistics and nothing to the project. All of
  it is in [privacy.md](privacy.md).
- **Removing it:** Windows Settings, Apps, Installed apps, knet, Uninstall.

## What is planned

In this order, and none of it is promised:

1. Builds made by GitHub from this repository for every change, so that a
   download no longer depends on one PC. With them every zip gets a statement
   signed by GitHub that says which workflow built it from which commit, which
   anybody can check.
2. An application to a programme that signs open source projects for free.
3. Signed releases, and this page saying how to check the signature.

Until then the honest state is the first sentence of this page.
