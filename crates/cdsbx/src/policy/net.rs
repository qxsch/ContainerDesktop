//! Address classes that the host enforces whatever a policy says.
use anyhow::{bail, ensure, Result};
use ipnet::IpNet;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::LazyLock,
};

/// OpenVMM's gateway for the guest's default network, 10.0.0.2/24. Its DNS service listens here.
pub(crate) const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
pub(crate) const GUEST_SUBNET: &str = "10.0.0.0/24";

/// Never reachable, not even through an explicit grant: the sandbox gateway and its subnet,
/// loopback, link-local and cloud metadata endpoints, multicast, broadcast and translation ranges
/// that could reach any of them.
const RESERVED: &[&str] = &[
    "0.0.0.0/8",
    GUEST_SUBNET,
    "100.100.100.200/32",
    "127.0.0.0/8",
    "168.63.129.16/32",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "192.88.99.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/96",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2002::/16",
    "fd00:ec2::254/128",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

/// Reachable only through a firewall or broker rule marked `private: true`.
const PRIVATE: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "2001:db8::/32",
    "fc00::/7",
];

fn parse_all(list: &[&str]) -> Vec<IpNet> {
    list.iter()
        .map(|n| n.parse().expect("static network"))
        .collect()
}

pub(crate) static RESERVED_NETS: LazyLock<Vec<IpNet>> = LazyLock::new(|| parse_all(RESERVED));
pub(crate) static PRIVATE_NETS: LazyLock<Vec<IpNet>> = LazyLock::new(|| parse_all(PRIVATE));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Public,
    Private,
    Reserved,
}

pub(crate) fn classify(ip: IpAddr) -> Class {
    if RESERVED_NETS.iter().any(|n| n.contains(&ip)) {
        Class::Reserved
    } else if PRIVATE_NETS.iter().any(|n| n.contains(&ip)) {
        Class::Private
    } else {
        Class::Public
    }
}

/// The class of every address in `net`, or `None` when it mixes public and protected addresses.
/// A private network may still contain a reserved one, as 10.0.0.0/8 contains the guest subnet.
pub(crate) fn class_of(net: &IpNet) -> Option<Class> {
    if RESERVED_NETS.iter().any(|r| r.contains(net)) {
        Some(Class::Reserved)
    } else if PRIVATE_NETS.iter().any(|p| p.contains(net)) {
        Some(Class::Private)
    } else if RESERVED_NETS
        .iter()
        .chain(PRIVATE_NETS.iter())
        .any(|p| net.contains(p))
    {
        None
    } else {
        Some(Class::Public)
    }
}

/// Reads `ADDRESS` or `ADDRESS/PREFIX`. Host bits must be clear so that a rule says what it means.
pub(crate) fn parse_net(text: &str) -> Result<IpNet> {
    ensure!(!text.contains('%'), "{text:?} must not name an IPv6 scope");
    let net = match text.parse::<IpNet>() {
        Ok(net) => net,
        Err(_) => match text.parse::<IpAddr>() {
            Ok(ip) => IpNet::from(ip),
            Err(_) => bail!("{text:?} is not an IPv4 or IPv6 address or CIDR"),
        },
    };
    ensure!(
        net.trunc() == net,
        "{text:?} has host bits set; use {}",
        net.trunc()
    );
    Ok(net)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn special_addresses_are_never_public() {
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "10.0.0.1",
            "224.1.1.1",
            "255.255.255.255",
            "0.1.2.3",
            "::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "fd00:ec2::254",
        ] {
            assert_eq!(classify(ip.parse().unwrap()), Class::Reserved, "{ip}");
        }
        for ip in [
            "192.168.1.1",
            "10.20.30.40",
            "100.64.0.2",
            "172.16.5.4",
            "fd12::1",
        ] {
            assert_eq!(classify(ip.parse().unwrap()), Class::Private, "{ip}");
        }
        for ip in ["140.82.112.3", "1.1.1.1", "2606:4700::1111"] {
            assert_eq!(classify(ip.parse().unwrap()), Class::Public, "{ip}");
        }
    }

    #[test]
    fn networks_are_classified_whole() {
        let class = |s: &str| class_of(&s.parse().unwrap());
        assert_eq!(class("10.20.0.0/16"), Some(Class::Private));
        assert_eq!(class("10.0.0.0/8"), Some(Class::Private));
        assert_eq!(class("10.0.0.0/24"), Some(Class::Reserved));
        assert_eq!(class("0.0.0.0/0"), None);
        assert_eq!(class("140.82.112.0/20"), Some(Class::Public));
        assert_eq!(class("8.0.0.0/7"), Some(Class::Public));
    }

    #[test]
    fn networks_must_be_canonical() {
        assert_eq!(parse_net("10.1.2.3").unwrap().to_string(), "10.1.2.3/32");
        assert_eq!(
            parse_net("2001:db8::/32").unwrap().to_string(),
            "2001:db8::/32"
        );
        for bad in [
            "10.0.0.5/24",
            "10.0.0.0/33",
            "example.org",
            "fe80::1%eth0",
            " 10.0.0.0/8",
            "",
        ] {
            assert!(parse_net(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn gateway_matches_nvx_default_network() {
        assert_eq!(nvx::host::config::DEFAULT_GUEST_NETWORK, "10.0.0.2/24");
        let subnet: IpNet = GUEST_SUBNET.parse().unwrap();
        assert!(subnet.contains(&IpAddr::V4(GATEWAY)));
    }
}
