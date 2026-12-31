# Third-party software

unbraid is built on other people's work. This file lists what the app and its engine include or download and under which
licence; the packages install it as `/usr/share/unbraid/THIRD-PARTY.md`. The complete licence texts, including every
Go module linked into the engine, ship inside the app from `app/notices.txt` (Settings, Licences). `engine/notices.sh`
regenerates that file after an engine build.

## The engine (unbraid-engine)

| Component | Used for | Licence |
|---|---|---|
| [sing-box](https://github.com/SagerNet/sing-box) 1.14.7, its Linux daemon, with the patches in `engine/patches/` | The VPN engine | GPL-3.0-or-later |
| [wireguard-go](https://github.com/sagernet/wireguard-go) (SagerNet fork), with the patches in `engine/patches/upstream/` | WireGuard inside the engine | MIT, Copyright WireGuard LLC |
| [Tailscale](https://github.com/tailscale/tailscale) (SagerNet fork), with the patches in `engine/patches/upstream/` | The built-in Tailscale client | BSD-3-Clause |
| [NetBird](https://github.com/netbirdio/netbird) 0.86.0, its client, and its [wireguard-go](https://github.com/netbirdio/wireguard-go) fork, with the patches in `engine/patches/` | The built-in NetBird client | BSD-3-Clause; none of its AGPL-3.0 folders (its servers) is in the engine. wireguard-go MIT |
| [sing-openconnect](https://github.com/sagernet/sing-openconnect) and [Pion DTLS](https://github.com/pion/dtls) | The FortiGate SSL VPN client | GPL-3.0-or-later; Pion MIT |
| [sing-tun](https://github.com/SagerNet/sing-tun), with the patches in `engine/patches/upstream/` | The engine's network interface | GPL-3.0-or-later |
| [gVisor](https://github.com/google/gvisor) (SagerNet fork), with the patches in `engine/patches/upstream/` | The engine's network stack | Apache-2.0 |
| [go-srp](https://github.com/ProtonMail/go-srp) | The sign-in proof for Proton accounts, inside the engine | MIT, Copyright Proton Technologies AG |
| Go standard library and runtime | Part of the engine | BSD-3-Clause |
| Go modules linked into the engine | Protocols, crypto and networking in sing-box | Each module's own licence, listed with its full text in `notices.txt` |
| [uTLS](https://github.com/metacubex/utls) | TLS fingerprints | BSD-3-Clause, with parts under LGPL-3.0 (with a static-linking exception) and MIT |
| [lzokay](https://github.com/jackoalan/lzokay) | The LZO code in go-lzo derives from it | MIT |

## The app

| Component | Used for | Licence |
|---|---|---|
| [Slint](https://slint.dev) | User interface | GPL-3.0, one of Slint's licence choices |
| [Material Symbols](https://github.com/google/material-design-icons) | Icons | Apache-2.0 |
| The [Rust](https://www.rust-lang.org) standard library | Language runtime | Apache-2.0 or MIT |
| [tokio](https://tokio.rs), [tonic](https://github.com/hyperium/tonic), [prost](https://github.com/tokio-rs/prost) | The app's line to its engine | MIT; prost Apache-2.0 |
| [rustls](https://github.com/rustls/rustls) with [ring](https://github.com/briansmith/ring), and [reqwest](https://github.com/seanmonstar/reqwest) | TLS, always checking the certificate's name, and the providers' APIs | Apache-2.0, ISC and MIT |
| [rusqlite](https://github.com/rusqlite/rusqlite), with SQLite | Local statistics | MIT; SQLite is in the public domain |
| [RustCrypto](https://github.com/RustCrypto)'s aes-gcm, scrypt, hmac and sha2 | Sealing the setup, and backup files | Apache-2.0 or MIT |
| [icu_normalizer](https://github.com/unicode-org/icu4x) | Reading a backup's passphrase the same however its accents were typed | Unicode-3.0 |
| [rqrr](https://github.com/WanzenBug/rqrr) | Reads QR codes from a picture at sign-in | MIT or Apache-2.0, and ISC |
| [ksni](https://github.com/iovxw/ksni) and [zbus](https://github.com/dbus2/zbus) | The tray icon, and the desktop's portals and notifications | Unlicense; MIT |
| [resvg](https://github.com/linebender/resvg) | Drawing SVG icons | Apache-2.0 or MIT |
| [clap](https://github.com/clap-rs/clap), with clap_complete and clap_mangen | The command line, its help, shell completions and manual pages | MIT or Apache-2.0 |
| About 350 more Rust crates | What the above build on | MIT, Apache-2.0, BSD, ISC, Zlib, Unicode and others, each in the app's full licence texts |
| [Big Shoulders Display](https://github.com/xotypeco/big_shoulders) | Font | SIL Open Font License 1.1 |
| [Onest](https://github.com/googlefonts/onest) | Font | SIL Open Font License 1.1 |
| [Martian Mono](https://github.com/evilmartians/mono) | Font | SIL Open Font License 1.1 |
| [Public Suffix List](https://publicsuffix.org), the rules of two labels or more of its ICANN section (`app/assets/shared_suffixes.txt`, as the Android app makes it) | Refusing a website name that many websites share, such as co.uk | MPL-2.0; the extract keeps the list's notice |
| [gluetun](https://github.com/qdm12/gluetun) | ExpressVPN OpenVPN profile and provider notes | MIT |
| [PIA manual-connections](https://github.com/pia-foss/manual-connections) | Sign-in and region steps for Private Internet Access | MIT |
| PIA certificate authority (`pia_ca_rsa_4096.crt`) | Pinning TLS to PIA's WireGuard servers | MIT, from PIA manual-connections |

## The introduction's sound

The first start's introduction (`app/assets/intro/intro.webm`) is a film made for unbraid. Its sound is mixed from seven
recordings on [Freesound](https://freesound.org), all under [Creative Commons 0 1.0](https://creativecommons.org/publicdomain/zero/1.0/),
a public domain dedication. CC0 asks for no credit; they are listed so each sound's source is on record.

| Freesound | Recording | Author | Used for |
|---|---|---|---|
| [426767](https://freesound.org/people/cMilan/sounds/426767/) | Apartment Room Tone.wav | cMilan | the room air under the whole film |
| [664929](https://freesound.org/people/vestibule-door/sounds/664929/) | rope leathery creaking.wav | vestibule-door | the cord turning in close-up |
| [596513](https://freesound.org/people/EugeneEverett/sounds/596513/) | Rope Tightening.wav | EugeneEverett | the fine crackle under the creaks |
| [624488](https://freesound.org/people/ValentinPetiteau/sounds/624488/) | Rope - leash - slide - tie - swoosh - movement - handle.wav | ValentinPetiteau | the strands sliding apart, and the strand drawing in to the slash |
| [792479](https://freesound.org/people/Vrymaa/sounds/792479/) | Jewel - Heavy ring | Vrymaa | the three ring clicks |
| [181889](https://freesound.org/people/PrdiChlp/sounds/181889/) | Whosh - Reversed/Reverbed breath | PrdiChlp | the air of the camera's rise |
| [141524](https://freesound.org/people/BStateham/sounds/141524/) | Taylor Guitar Harmonics Pluck 01.wav | BStateham | the title's note |

## Downloaded while the app runs

| Source | Used for | Licence |
|---|---|---|
| [gluetun-servers](https://github.com/qdm12/gluetun-servers) | Server lists for providers without a public API | MIT |
| Each provider's own API | Server lists, sign-in and keys | The provider's terms |

## Build tools

Cargo and the Rust compiler are under the Apache License 2.0 or MIT. slint-build (GPL-3.0, as Slint) compiles the
interface; protox (Apache-2.0 or MIT) and tonic-prost-build (MIT) compile the engine's .proto files, without protoc.
Cargo checks every crate it downloads against the checksum pinned in Cargo.lock. The tests also use rcgen (Apache-2.0
or MIT), which is not part of the app.

If you think something is missing or credited wrongly, please open an issue.
