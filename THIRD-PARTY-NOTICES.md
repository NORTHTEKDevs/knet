# Third-party notices

<!-- Written by pack/licences.py. Do not edit by hand. -->

knet is written in Kryos. These parts were made by others and keep their own licences. The full licence
texts are in [pack/licences.txt](pack/licences.txt), which the download carries as `licences.txt`.

| Part | Where | Licence | Source |
|---|---|---|---|
| Kryos 1.4.1: runtime and standard library, changed by knet | inside knet.exe and the server program | Apache-2.0 | <https://github.com/NORTHTEKDevs/kryos-lang> |
| Rust crates, listed below | inside knet.exe and the server program | see the list | <https://crates.io> |
| Rust standard library | inside knet.exe and the server program | MIT | <https://github.com/rust-lang/rust> |
| musl libc by Rich Felker and contributors | inside the server program | MIT and others | <https://musl.libc.org> |
| zig's runtime pieces | inside the server program | MIT | <https://github.com/ziglang/zig> |
| Microsoft C runtime | inside knet.exe | Microsoft's terms for Visual Studio | <https://visualstudio.microsoft.com> |
| Inter by Rasmus Andersson and contributors | ui/fonts, and design/web/fonts in the source code | SIL Open Font License 1.1 | <https://github.com/rsms/inter> |
| Wintun by WireGuard LLC | wintun.dll, beside the program | Wintun Prebuilt Binaries License | <https://www.wintun.net> |
| AdGuard DNS filter by AdGuard and the authors of the lists in it | trackers.txt, beside the program | GPL-3.0 | <https://github.com/AdguardTeam/AdGuardSDNSFilter> |

Kryos: commit 3ce2acf64e33bd03d55eeb88b9c1bb2a347b7557 of https://github.com/NORTHTEKDevs/kryos-lang, changed by knet with runtime/kryos-1.4.1.patch and the files in runtime/src. They are in knet's source code.

Wintun: its licence is in wintun-LICENSE.txt beside wintun.dll in the download. wintun.dll is not changed.

AdGuard DNS filter: the list is under the GNU General Public License version 3, the same text as knet's file LICENSE. It is not changed. Its source and the names of the lists in it are at https://github.com/AdguardTeam/AdGuardSDNSFilter and in the comments of the file.

SQLite is inside knet.exe too. It is in the public domain.

## Rust crates

Where a crate offers a choice of licences, one is named here.

| Crate | Version | Licence | Source |
|---|---|---|---|
| aead | 0.6.1 | MIT | <https://github.com/RustCrypto/traits> |
| aes | 0.9.4 | MIT | <https://github.com/RustCrypto/block-ciphers> |
| aes-gcm | 0.11.1 | MIT | <https://github.com/RustCrypto/AEADs> |
| aho-corasick | 1.1.4 | Unlicense | <https://github.com/BurntSushi/aho-corasick> |
| atomic-waker | 1.1.2 | MIT | <https://github.com/smol-rs/atomic-waker> |
| aws-lc-rs | 1.18.1 | ISC | <https://github.com/aws/aws-lc-rs> |
| aws-lc-sys | 0.45.0 | ISC and Apache-2.0 and MIT and BSD-3-Clause and MIT-0 | <https://github.com/aws/aws-lc-rs> |
| base64 | 0.22.1 | MIT | <https://github.com/marshallpierce/rust-base64> |
| base64 | 0.23.1 | MIT | <https://github.com/marshallpierce/rust-base64> |
| bitflags | 2.11.1 | MIT | <https://github.com/bitflags/bitflags> |
| block-buffer | 0.12.1 | MIT | <https://github.com/RustCrypto/utils> |
| byteorder | 1.5.0 | Unlicense | <https://github.com/BurntSushi/byteorder> |
| bytes | 1.11.1 | MIT | <https://github.com/tokio-rs/bytes> |
| cbc | 0.2.1 | MIT | <https://github.com/RustCrypto/block-modes> |
| cfg-if | 1.0.4 | MIT | <https://github.com/rust-lang/cfg-if> |
| chacha20 | 0.10.0 | MIT | <https://github.com/RustCrypto/stream-ciphers> |
| cipher | 0.5.3 | MIT | <https://github.com/RustCrypto/traits> |
| cmov | 0.5.4 | MIT | <https://github.com/RustCrypto/utils> |
| const-oid | 0.10.2 | MIT | <https://github.com/RustCrypto/formats> |
| cpubits | 0.1.1 | MIT | <https://github.com/RustCrypto/utils> |
| cpufeatures | 0.3.0 | MIT | <https://github.com/RustCrypto/utils> |
| crossterm | 0.28.1 | MIT | <https://github.com/crossterm-rs/crossterm> |
| crossterm_winapi | 0.9.1 | MIT | <https://github.com/crossterm-rs/crossterm-winapi> |
| crypto-common | 0.2.2 | MIT | <https://github.com/RustCrypto/traits> |
| ctr | 0.10.1 | MIT | <https://github.com/RustCrypto/block-modes> |
| ctutils | 0.4.4 | MIT | <https://github.com/RustCrypto/utils> |
| deranged | 0.5.9 | MIT | <https://github.com/jhpratt/deranged> |
| digest | 0.11.3 | MIT | <https://github.com/RustCrypto/traits> |
| dlmalloc | 0.2.14 | MIT | <https://github.com/alexcrichton/dlmalloc-rs> |
| equivalent | 1.0.2 | MIT | <https://github.com/indexmap-rs/equivalent> |
| errno | 0.3.14 | MIT | <https://github.com/lambda-fairy/rust-errno> |
| fallible-iterator | 0.2.0 | MIT | <https://github.com/sfackler/rust-fallible-iterator> |
| fallible-iterator | 0.3.0 | MIT | <https://github.com/sfackler/rust-fallible-iterator> |
| fallible-streaming-iterator | 0.1.9 | MIT | <https://github.com/sfackler/fallible-streaming-iterator> |
| fnv | 1.0.7 | MIT | <https://github.com/servo/rust-fnv> |
| foldhash | 0.2.0 | Zlib | <https://github.com/orlp/foldhash> |
| form_urlencoded | 1.2.3 | MIT | <https://github.com/servo/rust-url> |
| futures-channel | 0.3.32 | MIT | <https://github.com/rust-lang/futures-rs> |
| futures-core | 0.3.32 | MIT | <https://github.com/rust-lang/futures-rs> |
| futures-io | 0.3.32 | MIT | <https://github.com/rust-lang/futures-rs> |
| futures-sink | 0.3.32 | MIT | <https://github.com/rust-lang/futures-rs> |
| futures-task | 0.3.32 | MIT | <https://github.com/rust-lang/futures-rs> |
| futures-util | 0.3.32 | MIT | <https://github.com/rust-lang/futures-rs> |
| getrandom | 0.2.17 | MIT | <https://github.com/rust-random/getrandom> |
| getrandom | 0.4.2 | MIT | <https://github.com/rust-random/getrandom> |
| ghash | 0.6.0 | MIT | <https://github.com/RustCrypto/universal-hashes> |
| h2 | 0.4.16 | MIT | <https://github.com/hyperium/h2> |
| hashbrown | 0.17.1 | MIT | <https://github.com/rust-lang/hashbrown> |
| hashlink | 0.12.3 | MIT | <https://github.com/djc/hashlink> |
| hmac | 0.13.0 | MIT | <https://github.com/RustCrypto/MACs> |
| http | 1.4.0 | MIT | <https://github.com/hyperium/http> |
| http-body | 1.0.1 | MIT | <https://github.com/hyperium/http-body> |
| http-body-util | 0.1.3 | MIT | <https://github.com/hyperium/http-body> |
| httparse | 1.10.1 | MIT | <https://github.com/seanmonstar/httparse> |
| hybrid-array | 0.4.12 | MIT | <https://github.com/RustCrypto/hybrid-array> |
| hyper | 1.9.0 | MIT | <https://github.com/hyperium/hyper> |
| hyper-rustls | 0.27.9 | MIT | <https://github.com/rustls/hyper-rustls> |
| hyper-util | 0.1.20 | MIT | <https://github.com/hyperium/hyper-util> |
| icu_collections | 2.2.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_locale_core | 2.2.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_normalizer | 2.2.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_normalizer_data | 2.2.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_properties | 2.2.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_properties_data | 2.2.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| icu_provider | 2.2.0 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| idna | 1.1.0 | MIT | <https://github.com/servo/rust-url/> |
| idna_adapter | 1.2.2 | MIT | <https://github.com/hsivonen/idna_adapter> |
| indexmap | 2.14.0 | MIT | <https://github.com/indexmap-rs/indexmap> |
| inout | 0.2.6 | MIT | <https://github.com/RustCrypto/utils> |
| ipnet | 2.12.0 | MIT | <https://github.com/krisprice/ipnet> |
| itoa | 1.0.18 | MIT | <https://github.com/dtolnay/itoa> |
| libc | 0.2.186 | MIT | <https://github.com/rust-lang/libc> |
| libmimalloc-sys | 0.1.49 | MIT | <https://github.com/purpleprotocol/mimalloc_rust/tree/master/libmimalloc-sys> |
| libsqlite3-sys | 0.41.0 | MIT | <https://github.com/rusqlite/rusqlite> |
| linux-raw-sys | 0.4.15 | MIT | <https://github.com/sunfishcode/linux-raw-sys> |
| litemap | 0.8.2 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| lock_api | 0.4.14 | MIT | <https://github.com/Amanieu/parking_lot> |
| log | 0.4.29 | MIT | <https://github.com/rust-lang/log> |
| md-5 | 0.11.0 | MIT | <https://github.com/RustCrypto/hashes> |
| memchr | 2.8.0 | Unlicense | <https://github.com/BurntSushi/memchr> |
| mimalloc | 0.1.52 | MIT | <https://github.com/purpleprotocol/mimalloc_rust> |
| mio | 1.2.0 | MIT | <https://github.com/tokio-rs/mio> |
| native-tls | 0.2.18 | MIT | <https://github.com/rust-native-tls/rust-native-tls> |
| num-conv | 0.2.2 | MIT | <https://github.com/jhpratt/num-conv> |
| once_cell | 1.21.4 | MIT | <https://github.com/matklad/once_cell> |
| parking_lot | 0.12.5 | MIT | <https://github.com/Amanieu/parking_lot> |
| parking_lot_core | 0.9.12 | MIT | <https://github.com/Amanieu/parking_lot> |
| pem | 4.0.1 | MIT | <https://github.com/jcreekmore/pem-rs.git> |
| percent-encoding | 2.3.2 | MIT | <https://github.com/servo/rust-url/> |
| phf | 0.13.1 | MIT | <https://github.com/rust-phf/rust-phf> |
| phf_shared | 0.13.1 | MIT | <https://github.com/rust-phf/rust-phf> |
| pin-project-lite | 0.2.17 | MIT | <https://github.com/taiki-e/pin-project-lite> |
| polyval | 0.7.3 | MIT | <https://github.com/RustCrypto/universal-hashes> |
| postgres | 0.19.13 | MIT | <https://github.com/rust-postgres/rust-postgres> |
| postgres-native-tls | 0.5.3 | MIT | <https://github.com/rust-postgres/rust-postgres> |
| postgres-protocol | 0.6.12 | MIT | <https://github.com/rust-postgres/rust-postgres> |
| postgres-types | 0.2.14 | MIT | <https://github.com/rust-postgres/rust-postgres> |
| potential_utf | 0.1.5 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| powerfmt | 0.2.1 | MIT | <https://github.com/jhpratt/powerfmt> |
| proc-macro2 | 1.0.106 | MIT | <https://github.com/dtolnay/proc-macro2> |
| quote | 1.0.45 | MIT | <https://github.com/dtolnay/quote> |
| rand | 0.10.1 | MIT | <https://github.com/rust-random/rand> |
| rand_core | 0.10.1 | MIT | <https://github.com/rust-random/rand_core> |
| rcgen | 0.14.12 | MIT | <https://github.com/rustls/rcgen> |
| regex | 1.12.3 | MIT | <https://github.com/rust-lang/regex> |
| regex-automata | 0.4.14 | MIT | <https://github.com/rust-lang/regex> |
| regex-syntax | 0.8.10 | MIT | <https://github.com/rust-lang/regex> |
| reqwest | 0.12.28 | MIT | <https://github.com/seanmonstar/reqwest> |
| ring | 0.17.14 | Apache-2.0 and ISC | <https://github.com/briansmith/ring> |
| rusqlite | 0.44.0 | MIT | <https://github.com/rusqlite/rusqlite> |
| rustix | 0.38.44 | MIT | <https://github.com/bytecodealliance/rustix> |
| rustls | 0.23.46 | MIT | <https://github.com/rustls/rustls> |
| rustls-pemfile | 2.2.0 | MIT | <https://github.com/rustls/pemfile> |
| rustls-pki-types | 1.14.1 | MIT | <https://github.com/rustls/pki-types> |
| rustls-webpki | 0.103.16 | ISC | <https://github.com/rustls/webpki> |
| ryu | 1.0.23 | BSL-1.0 | <https://github.com/dtolnay/ryu> |
| schannel | 0.1.29 | MIT | <https://github.com/steffengy/schannel-rs> |
| scopeguard | 1.2.0 | MIT | <https://github.com/bluss/scopeguard> |
| serde | 1.0.228 | MIT | <https://github.com/serde-rs/serde> |
| serde_core | 1.0.228 | MIT | <https://github.com/serde-rs/serde> |
| serde_urlencoded | 0.7.1 | MIT | <https://github.com/nox/serde_urlencoded> |
| sha2 | 0.11.0 | MIT | <https://github.com/RustCrypto/hashes> |
| signal-hook | 0.3.18 | MIT | <https://github.com/vorner/signal-hook> |
| signal-hook-mio | 0.2.5 | MIT | <https://github.com/vorner/signal-hook> |
| signal-hook-registry | 1.4.8 | MIT | <https://github.com/vorner/signal-hook> |
| siphasher | 1.0.3 | MIT | <https://github.com/jedisct1/rust-siphash> |
| slab | 0.4.12 | MIT | <https://github.com/tokio-rs/slab> |
| smallvec | 1.15.1 | MIT | <https://github.com/servo/rust-smallvec> |
| socket2 | 0.6.3 | MIT | <https://github.com/rust-lang/socket2> |
| stable_deref_trait | 1.2.1 | MIT | <https://github.com/storyyeller/stable_deref_trait> |
| stringprep | 0.1.5 | MIT | <https://github.com/sfackler/rust-stringprep> |
| subtle | 2.6.1 | BSD-3-Clause | <https://github.com/dalek-cryptography/subtle> |
| syn | 2.0.117 | MIT | <https://github.com/dtolnay/syn> |
| sync_wrapper | 1.0.2 | Apache-2.0 | <https://github.com/Actyx/sync_wrapper> |
| synstructure | 0.13.2 | MIT | <https://github.com/mystor/synstructure> |
| time | 0.3.55 | MIT | <https://github.com/time-rs/time> |
| time-core | 0.1.9 | MIT | <https://github.com/time-rs/time> |
| tinystr | 0.8.3 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| tinyvec | 1.11.0 | Zlib | <https://github.com/Lokathor/tinyvec> |
| tinyvec_macros | 0.1.1 | Zlib | <https://github.com/Soveu/tinyvec_macros> |
| tokio | 1.53.3 | MIT | <https://github.com/tokio-rs/tokio> |
| tokio-native-tls | 0.3.1 | MIT | <https://github.com/tokio-rs/tls> |
| tokio-postgres | 0.7.18 | MIT | <https://github.com/rust-postgres/rust-postgres> |
| tokio-rustls | 0.26.4 | MIT | <https://github.com/rustls/tokio-rustls> |
| tokio-util | 0.7.18 | MIT | <https://github.com/tokio-rs/tokio> |
| tower | 0.5.3 | MIT | <https://github.com/tower-rs/tower> |
| tower-http | 0.6.10 | MIT | <https://github.com/tower-rs/tower-http> |
| tower-layer | 0.3.3 | MIT | <https://github.com/tower-rs/tower> |
| tower-service | 0.3.3 | MIT | <https://github.com/tower-rs/tower> |
| tracing | 0.1.44 | MIT | <https://github.com/tokio-rs/tracing> |
| tracing-core | 0.1.36 | MIT | <https://github.com/tokio-rs/tracing> |
| try-lock | 0.2.5 | MIT | <https://github.com/seanmonstar/try-lock> |
| typenum | 1.20.0 | MIT | <https://github.com/paholg/typenum> |
| unicode-bidi | 0.3.18 | MIT | <https://github.com/servo/unicode-bidi> |
| unicode-ident | 1.0.24 | MIT and Unicode-3.0 | <https://github.com/dtolnay/unicode-ident> |
| unicode-normalization | 0.1.25 | MIT | <https://github.com/unicode-rs/unicode-normalization> |
| unicode-properties | 0.1.4 | MIT | <https://github.com/unicode-rs/unicode-properties> |
| universal-hash | 0.6.1 | MIT | <https://github.com/RustCrypto/traits> |
| untrusted | 0.9.0 | ISC | <https://github.com/briansmith/untrusted> |
| url | 2.5.9 | MIT | <https://github.com/servo/rust-url> |
| utf8_iter | 1.0.4 | MIT | <https://github.com/hsivonen/utf8_iter> |
| want | 0.3.1 | MIT | <https://github.com/seanmonstar/want> |
| webpki-roots | 0.26.11 | CDLA-Permissive-2.0 | <https://github.com/rustls/webpki-roots> |
| webpki-roots | 1.0.10 | CDLA-Permissive-2.0 | <https://github.com/rustls/webpki-roots> |
| whoami | 2.1.2 | MIT | <https://github.com/ardaku/whoami> |
| winapi | 0.3.9 | MIT | <https://github.com/retep998/winapi-rs> |
| windows-link | 0.2.1 | MIT | <https://github.com/microsoft/windows-rs> |
| windows-sys | 0.61.2 | MIT | <https://github.com/microsoft/windows-rs> |
| writeable | 0.6.3 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| yasna | 0.6.0 | MIT | <https://github.com/qnighy/yasna.rs> |
| yoke | 0.8.2 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zerofrom | 0.1.8 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zeroize | 1.8.2 | MIT | <https://github.com/RustCrypto/utils> |
| zerotrie | 0.2.4 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
| zerovec | 0.11.6 | Unicode-3.0 | <https://github.com/unicode-org/icu4x> |
