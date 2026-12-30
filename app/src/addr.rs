//! Checks on the addresses a provider's reply hands us, before they are saved or used. A malformed value would only fail
//! later, when the engine reads it, on every connect; a host name or a local address as a server would send the handshake
//! to a lookup on this computer's own network or to a device on it.

use crate::compiler::ipv4;
use crate::error::{Error, Result};
use crate::manual::ovpn_hosts;
use crate::model::{Link, Server};
use std::sync::LazyLock;

/// Ranges no VPN server is at: this network, private, carrier-grade NAT, loopback, link-local, the IETF block, multicast
/// and reserved (with broadcast). Documentation ranges lead nowhere and are left to fail on their own.
static LOCAL: LazyLock<Vec<(u64, u32)>> = LazyLock::new(|| {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.168.0.0/16",
        "224.0.0.0/3",
    ]
    .iter()
    .filter_map(|r| ipv4(r))
    .collect()
});

/// Whether `ip` is a bare dotted IPv4 address (no prefix, no leading zeros).
pub fn bare(ip: &str) -> bool {
    !ip.contains('/') && ip == ip.trim() && ipv4(ip).is_some()
}

/// Whether `ip` is a [`bare`] address a server on the internet can have.
pub fn server(ip: &str) -> bool {
    bare(ip) && ipv4(ip).is_some_and(|(a, _)| LOCAL.iter().all(|(b, len)| (a ^ b) >> (32 - len) != 0))
}

/// The tunnel address a provider assigns this computer, without its mask; none unless an IPv4 address (with or without
/// one).
pub fn assigned(ip: &str) -> Option<&str> {
    let address = ip.split('/').next()?;
    (ip == ip.trim() && ipv4(ip).is_some()).then_some(address)
}

/// Fails unless `s` has an address that may be connected to. A server saved before addresses were checked, used when the
/// provider's list can't be read, can hold one that may not.
pub fn usable(s: &Server) -> Result<()> {
    if server(&s.ip) { Ok(()) } else { Err(Error::BadAddress(s.name.clone())) }
}

/// Whether a provider's tunnel `l` connects only to addresses a server on the internet can have: alternate entries too,
/// and every remote of an OpenVPN profile, which the provider sends apart from the server's address.
pub fn usable_link(l: &Link) -> bool {
    server(&l.server().ip)
        && match l {
            Link::Wg { peer, entries, .. } => {
                server(peer.endpoint.rsplit_once(':').map_or(peer.endpoint.as_str(), |(host, _)| host))
                    && entries.iter().all(|e| server(e))
            }
            Link::Ovpn { profile, .. } => {
                let hosts = ovpn_hosts(profile);
                !hosts.is_empty() && hosts.iter().all(|h| server(h))
            }
            // The user's own servers, and Tailscale and NetBird exits: not a provider's tunnels, so not asked about here.
            Link::Ss { .. } | Link::Forti { .. } | Link::Socks5 { .. } | Link::Ts { .. } | Link::Nb { .. } => true,
        }
}

/// The error for a provider reply that holds a malformed address or key.
pub fn unexpected(provider: &str) -> Error {
    Error::Fail(format!("Unexpected reply from {provider}. Try again later"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_addresses() {
        for ip in ["1.2.3.4", "185.65.135.9", "89.187.175.235", "223.255.255.254"] {
            assert!(server(ip), "{ip}");
        }
        for ip in [
            "89.187.175.947235",
            "10.0.0.9",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "1.2.3.4/32",
            " 1.2.3.4",
            "01.2.3.4",
            "host.example",
            "",
            "1.2.3",
        ] {
            assert!(!server(ip), "{ip}");
        }
    }

    #[test]
    fn assigned_addresses() {
        assert_eq!(Some("10.68.1.2"), assigned("10.68.1.2/32"));
        assert_eq!(Some("172.16.1.2"), assigned("172.16.1.2"));
        for ip in ["10.68.1.2.5", "10.68.1.256", "fc00::2/128", " 10.1.1.1", "", "x"] {
            assert_eq!(None, assigned(ip), "{ip}");
        }
    }
}
