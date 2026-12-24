//! Which endpoints may be contacted.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use url::{Host, Url};

pub const MAX_URL_BYTES: usize = 2048;

/// Ranges that are not (only) public hosts. From the IANA special-purpose registry, plus
/// multicast and the address at which Azure serves its virtual machines.
const DENIED_V4: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),        // this network
    ([10, 0, 0, 0], 8),       // private
    ([100, 64, 0, 0], 10),    // carrier-grade NAT
    ([127, 0, 0, 0], 8),      // loopback
    ([168, 63, 129, 16], 32), // Azure platform services
    ([169, 254, 0, 0], 16),   // link-local, cloud metadata
    ([172, 16, 0, 0], 12),    // private
    ([192, 0, 0, 0], 24),     // protocol assignments
    ([192, 0, 2, 0], 24),     // documentation
    ([192, 88, 99, 0], 24),   // 6to4 relays
    ([192, 168, 0, 0], 16),   // private
    ([198, 18, 0, 0], 15),    // benchmarking
    ([198, 51, 100, 0], 24),  // documentation
    ([203, 0, 113, 0], 24),   // documentation
    ([224, 0, 0, 0], 4),      // multicast
    ([240, 0, 0, 0], 4),      // reserved, broadcast
];

/// Exceptions within 2000::/3, the only range from which public addresses are assigned.
const DENIED_V6: &[([u16; 8], u32)] = &[
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23), // protocol assignments: Teredo, benchmarking, ORCHID
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32), // documentation
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16), // 6to4, embeds an IPv4 address
    ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20), // documentation
];

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let bits = ip.to_bits();
    !DENIED_V4.iter().any(|(net, len)| {
        let shift = 32 - u32::from(*len);
        bits >> shift == Ipv4Addr::from(*net).to_bits() >> shift
    })
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    // NAT64: a gateway translates this to the IPv4 address at the end.
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [.., a, b, c, d] = ip.octets();
        return is_public_v4(Ipv4Addr::new(a, b, c, d));
    }
    // Leaves out everything else that is special, including loopback, IPv4-mapped and
    // IPv4-compatible addresses, unique local, link-local, and multicast.
    if segments[0] & 0xe000 != 0x2000 {
        return false;
    }
    let bits = ip.to_bits();
    !DENIED_V6.iter().any(|(net, len)| {
        let shift = 128 - len;
        bits >> shift == Ipv6Addr::from(*net).to_bits() >> shift
    })
}

/// Whether `ip` is an ordinary address on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

/// What the operator of the instance allows. The default is HTTPS to public addresses.
#[derive(Debug, Clone, Default)]
pub struct AddressPolicy {
    pub allow_http: bool,
    /// Networks that may be contacted although they are not public.
    pub allowed_networks: Vec<IpNet>,
}

impl AddressPolicy {
    pub fn allows(&self, ip: IpAddr) -> bool {
        is_public(ip) || self.allowed_networks.iter().any(|net| net.contains(&ip))
    }

    /// Parse an endpoint. `Err` is a stable reason. A host name is not resolved here: its
    /// addresses are checked with every attempt, because they can change at any time.
    pub fn parse_url(&self, raw: &str) -> Result<Url, &'static str> {
        if raw.len() > MAX_URL_BYTES {
            return Err("too_long");
        }
        let url = Url::parse(raw).map_err(|_| "invalid")?;
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            "http" => return Err("https_required"),
            _ => return Err("invalid"),
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("credentials_not_allowed");
        }
        if url.fragment().is_some() || url.port() == Some(0) {
            return Err("invalid");
        }
        // Escaping can make it longer.
        if url.as_str().len() > MAX_URL_BYTES {
            return Err("too_long");
        }
        // The parser has already turned spellings such as 0x7f.1 or 2130706433 into addresses.
        let ip = match url.host() {
            None => return Err("invalid"),
            // Names without a dot exist in private networks only.
            Some(Host::Domain(name))
                if self.allowed_networks.is_empty()
                    && !name.trim_end_matches('.').contains('.') =>
            {
                return Err("address_not_allowed");
            }
            Some(Host::Domain(_)) => return Ok(url),
            Some(Host::Ipv4(ip)) => IpAddr::V4(ip),
            Some(Host::Ipv6(ip)) => IpAddr::V6(ip),
        };
        if self.allows(ip) {
            Ok(url)
        } else {
            Err("address_not_allowed")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_public() {
        for (ip, public) in [
            ("1.1.1.1", true),
            ("8.8.8.8", true),
            ("9.255.255.255", true),
            ("11.0.0.0", true),
            ("100.63.255.255", true),
            ("100.128.0.0", true),
            ("169.253.255.255", true),
            ("172.15.255.255", true),
            ("172.32.0.0", true),
            ("192.0.1.1", true),
            ("192.167.255.255", true),
            ("198.17.255.255", true),
            ("198.20.0.0", true),
            ("223.255.255.255", true),
            ("0.0.0.0", false),
            ("0.1.2.3", false),
            ("10.0.0.1", false),
            ("10.255.255.255", false),
            ("100.64.0.1", false),
            ("100.100.100.200", false),
            ("100.127.255.255", false),
            ("127.0.0.1", false),
            ("127.255.255.254", false),
            ("168.63.129.16", false),
            ("169.254.0.1", false),
            ("169.254.169.254", false),
            ("172.16.0.1", false),
            ("172.31.255.255", false),
            ("192.0.0.192", false),
            ("192.0.2.1", false),
            ("192.88.99.1", false),
            ("192.168.1.1", false),
            ("198.18.0.1", false),
            ("198.19.255.255", false),
            ("198.51.100.7", false),
            ("203.0.113.7", false),
            ("224.0.0.1", false),
            ("239.255.255.255", false),
            ("240.0.0.1", false),
            ("255.255.255.255", false),
            ("2606:4700:4700::1111", true),
            ("2001:4860:4860::8888", true),
            ("2001:200::1", true),
            ("2a00:1450::1", true),
            ("::", false),
            ("::1", false),
            // IPv4-compatible and IPv4-mapped, even of public addresses.
            ("::7f00:1", false),
            ("::8.8.8.8", false),
            ("::ffff:127.0.0.1", false),
            ("::ffff:169.254.169.254", false),
            ("::ffff:8.8.8.8", false),
            ("::ffff:0:127.0.0.1", false),
            // NAT64
            ("64:ff9b::8.8.8.8", true),
            ("64:ff9b::10.0.0.1", false),
            ("64:ff9b::127.0.0.1", false),
            ("64:ff9b::169.254.169.254", false),
            ("64:ff9b::1:8.8.8.8", false),
            ("64:ff9b:1::8.8.8.8", false),
            ("100::1", false),
            // Teredo, benchmarking, ORCHID
            ("2001::1", false),
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", false),
            ("2001:2::1", false),
            ("2001:20::1", false),
            ("2001:db8::1", false),
            // 6to4
            ("2002:7f00:1::1", false),
            ("2002:808:808::1", false),
            ("3fff::1", false),
            ("4000::1", false),
            ("5f00::1", false),
            ("fc00::1", false),
            ("fd00:ec2::254", false),
            ("fe80::1", false),
            ("fec0::1", false),
            ("ff02::1", false),
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(is_public(ip), public, "{ip}");
        }
    }

    #[test]
    fn allowed_networks_widen_the_policy_by_exactly_themselves() {
        let policy = AddressPolicy {
            allowed_networks: vec!["10.1.0.0/16".parse().unwrap()],
            ..AddressPolicy::default()
        };
        assert!(policy.allows("10.1.2.3".parse().unwrap()));
        assert!(policy.allows("1.1.1.1".parse().unwrap()));
        assert!(!policy.allows("10.2.0.1".parse().unwrap()));
        assert!(!policy.allows("::ffff:10.1.2.3".parse().unwrap()));
        policy.parse_url("https://10.1.2.3/hook").unwrap();
    }

    #[test]
    fn urls() {
        let policy = AddressPolicy::default();
        for good in [
            "https://example.com",
            "https://example.com:8443/hook?token=x",
            "HTTPS://EXAMPLE.com/",
            "https://1.1.1.1/",
            "https://[2606:4700:4700::1111]/",
        ] {
            policy.parse_url(good).unwrap();
        }
        for (bad, reason) in [
            ("http://example.com/", "https_required"),
            ("ftp://example.com/", "invalid"),
            ("file:///etc/passwd", "invalid"),
            ("example.com", "invalid"),
            ("", "invalid"),
            ("https://", "invalid"),
            ("https://example.com:0/", "invalid"),
            ("https://example.com/#x", "invalid"),
            ("https://user@example.com/", "credentials_not_allowed"),
            ("https://user:pw@example.com/", "credentials_not_allowed"),
            ("https://:pw@example.com/", "credentials_not_allowed"),
            // Loopback in every spelling.
            ("https://127.0.0.1/", "address_not_allowed"),
            ("https://127.1/", "address_not_allowed"),
            ("https://2130706433/", "address_not_allowed"),
            ("https://0x7f000001/", "address_not_allowed"),
            ("https://0x7f.0.0.1/", "address_not_allowed"),
            ("https://0177.0.0.1/", "address_not_allowed"),
            ("https://017700000001/", "address_not_allowed"),
            ("https://127.0.0.1./", "address_not_allowed"),
            ("https://%31%32%37.0.0.1/", "address_not_allowed"),
            ("https://\u{ff11}27.0.0.1/", "address_not_allowed"),
            ("https://0/", "address_not_allowed"),
            ("https://[::1]/", "address_not_allowed"),
            ("https://[::ffff:127.0.0.1]/", "address_not_allowed"),
            ("https://[::ffff:7f00:1]/", "address_not_allowed"),
            (
                "https://169.254.169.254/latest/meta-data",
                "address_not_allowed",
            ),
            ("https://[fd00:ec2::254]/", "address_not_allowed"),
        ] {
            assert_eq!(policy.parse_url(bad).unwrap_err(), reason, "{bad}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_URL_BYTES));
        assert_eq!(policy.parse_url(&long).unwrap_err(), "too_long");
        let escaped = format!("https://example.com/{}", "\u{e9}".repeat(700));
        assert_eq!(policy.parse_url(&escaped).unwrap_err(), "too_long");

        let http = AddressPolicy {
            allow_http: true,
            ..AddressPolicy::default()
        };
        http.parse_url("http://example.com/").unwrap();
        assert!(http.parse_url("http://127.0.0.1/").is_err());
    }

    #[test]
    fn names_without_a_dot_need_a_private_network() {
        let open = AddressPolicy::default();
        for url in ["https://postgres/", "https://localhost/", "https://vault./"] {
            assert_eq!(open.parse_url(url).unwrap_err(), "address_not_allowed");
        }
        assert!(open.parse_url("https://example.com./").is_ok());
        let lan = AddressPolicy {
            allowed_networks: vec!["10.0.0.0/8".parse().unwrap()],
            ..AddressPolicy::default()
        };
        assert!(lan.parse_url("https://erp/").is_ok());
    }
}
