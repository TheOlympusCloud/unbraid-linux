# Security

unbraid handles VPN credentials and decides where every connection goes, so security reports matter a lot here.

## Reporting a problem

Please don't open a public issue for a security problem. Report it privately through this repository's Security tab
(Report a vulnerability). Describe what you found, which version you tested (`unbraid --version`, or Settings, About &
support), your distribution and, if you can, the steps to reproduce it. You'll get a reply within a few days.

Please give a reasonable amount of time for a fix before you publish details. Fixed issues are mentioned in the release
notes.

## What counts

Anything that could expose a user's traffic, DNS lookups, credentials or keys. Some examples: a program reaching the
internet outside its chosen route, a leak while unbraid connects or reconnects, secrets written to disk or logs
unencrypted, another user on the computer reaching or changing someone's connection through the engine's socket, or the
engine (which runs as root) doing anything for a config beyond networking.

Problems in sing-box itself are best reported to the [sing-box project](https://github.com/SagerNet/sing-box). If you're
not sure where a problem belongs, send it here.

## Backup files

*Settings, Backup and restore* and `unbraid backup` save the setup to a file locked with a passphrase the user chooses.
Own servers' keys and passwords, and the home WireGuard peer, go in only with *Include server keys and passwords*, off by
default. Without them a WireGuard server keeps its name, endpoint and public key, an OpenVPN server its name, and a
Shadowsocks, FortiGate or SOCKS5 server everything but its login, key and plugin options. Such a server's routes stay
blocked until it gets its config again; on the same computer, all but WireGuard take it from the identical server that is
already there. The file never holds provider sign-ins, Tailscale's or NetBird's keys or server, trusted Wi-Fi names or
statistics, and never sets the address or key of a provider's server.

- **Key:** scrypt ([RFC 7914](https://www.rfc-editor.org/rfc/rfc7914)) with N = 2^16, r = 8, p = 2 (64 MiB) and a random
  16-byte salt turns the passphrase (Unicode NFC, UTF-8) into an AES key and an HMAC key.
- **Encryption:** AES-256-GCM with a random 12-byte nonce; the header is authenticated with it.
- **Wrong passphrase or damaged file:** a SHA-256 checksum finds accidental damage before any key is made, and a 16-byte
  HMAC-SHA256 value tells a wrong passphrase apart. A deliberately changed file can be reported as a wrong passphrase;
  AES-GCM still refuses it.
- **Limits:** files are at most 8 MiB, and the memory and work a file may ask of scrypt are capped. What it holds is
  checked like anything typed into the app before it replaces the setup.

The file's size and header stay visible without the passphrase. The passphrase is the weak point: anyone with the file
can try to guess it. It needs at least 8 characters, and the app's best rating when keys are included.

## Supported versions

Only the latest release gets security fixes.
