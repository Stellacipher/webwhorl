//! Expands IP range targets into individual hosts.
//!
//! Accepted forms, each optionally prefixed with `http://` or `https://`:
//! `10.0.0.0/24` (CIDR), `10.0.0.1-10.0.0.20` (full range),
//! `10.0.0.1-20` (last-octet range), and the IPv6 equivalents of the first two.
//! IPv4 ranges may end in a port: `10.0.0.0/24:8080`.

use anyhow::{Result, bail};
use ipnet::IpNet;
use std::net::IpAddr;

/// Refuse to expand more than this many hosts from a single range.
pub const MAX_HOSTS: u128 = 65_536;

fn host(scheme: &str, ip: IpAddr, port: &str) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{scheme}{v4}{port}"),
        IpAddr::V6(v6) => format!("{scheme}[{v6}]{port}"),
    }
}

fn to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn from_u128(n: u128, v6: bool) -> IpAddr {
    if v6 { IpAddr::V6(n.into()) } else { IpAddr::V4((n as u32).into()) }
}

fn check_size(spec: &str, count: u128) -> Result<()> {
    if count > MAX_HOSTS {
        bail!("range '{spec}' has {count} addresses; the limit is {MAX_HOSTS} per range (split it up)");
    }
    Ok(())
}

/// Returns `None` when `spec` is not a range, so it is scanned as given.
pub fn expand(spec: &str) -> Result<Option<Vec<String>>> {
    let (scheme, rest) = match spec.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") => {
            (format!("{}://", s.to_ascii_lowercase()), r)
        }
        Some(_) => return Ok(None),
        None => (String::new(), spec),
    };
    let rest = rest.trim_end_matches('/');
    // Exactly one ':' can only be an IPv4 range with a port.
    let (rest, port) = match rest.split_once(':') {
        Some((r, p)) if !p.contains(':') => match p.parse::<u16>() {
            Ok(n) if n > 0 => (r, format!(":{n}")),
            _ => return Ok(None),
        },
        _ => (rest, String::new()),
    };

    if rest.contains('/') {
        let Ok(net) = rest.parse::<IpNet>() else { return Ok(None) };
        let size = 1u128 << (net.max_prefix_len() - net.prefix_len()).min(127);
        check_size(spec, size)?;
        // hosts() skips the network and broadcast addresses of IPv4 nets
        // larger than /31, which never answer HTTP anyway.
        return Ok(Some(net.hosts().map(|ip| host(&scheme, ip, &port)).collect()));
    }

    let Some((a, b)) = rest.split_once('-') else { return Ok(None) };
    let Ok(start) = a.trim().parse::<IpAddr>() else { return Ok(None) };
    let end: IpAddr = match b.trim().parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => match (start, b.trim().parse::<u8>()) {
            (IpAddr::V4(v4), Ok(last)) => {
                let o = v4.octets();
                IpAddr::V4([o[0], o[1], o[2], last].into())
            }
            _ => bail!("bad IP range '{spec}'"),
        },
    };
    if start.is_ipv4() != end.is_ipv4() {
        bail!("IP range '{spec}' mixes IPv4 and IPv6");
    }
    let (lo, hi) = (to_u128(start), to_u128(end));
    if hi < lo {
        bail!("IP range '{spec}' ends before it starts");
    }
    check_size(spec, hi - lo + 1)?;
    Ok(Some((lo..=hi).map(|n| host(&scheme, from_u128(n, start.is_ipv6()), &port)).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(s: &str) -> Vec<String> {
        expand(s).unwrap().unwrap()
    }

    #[test]
    fn cidr() {
        let v = ex("192.168.1.0/30");
        assert_eq!(v, vec!["192.168.1.1", "192.168.1.2"]);
        assert_eq!(ex("10.0.0.5/32"), vec!["10.0.0.5"]);
        assert_eq!(ex("https://10.0.0.0/31"), vec!["https://10.0.0.0", "https://10.0.0.1"]);
        assert_eq!(ex("2001:db8::/127"), vec!["[2001:db8::]", "[2001:db8::1]"]);
    }

    #[test]
    fn ranges() {
        assert_eq!(ex("10.0.0.254-10.0.1.1").len(), 4);
        assert_eq!(ex("10.0.0.1-3"), vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
        assert!(expand("10.0.0.9-3").is_err());
    }

    #[test]
    fn ports() {
        assert_eq!(ex("10.0.0.0/31:8080"), vec!["10.0.0.0:8080", "10.0.0.1:8080"]);
        assert_eq!(ex("https://10.0.0.1-2:8443"), vec!["https://10.0.0.1:8443", "https://10.0.0.2:8443"]);
        assert!(expand("example.com:8080").unwrap().is_none());
        assert!(expand("10.0.0.1:8080").unwrap().is_none());
    }

    #[test]
    fn non_ranges_pass_through() {
        for s in ["example.com", "http://example.com/a/b", "my-host.example", "10.0.0.1", "http://10.0.0.1/admin", "ftp://x"] {
            assert!(expand(s).unwrap().is_none(), "{s}");
        }
    }

    #[test]
    fn too_big() {
        assert!(expand("10.0.0.0/8").is_err());
        assert!(expand("2001:db8::/64").is_err());
        assert_eq!(ex("10.0.0.0/16").len(), 65_534);
    }
}
