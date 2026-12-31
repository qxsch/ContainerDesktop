//! The shorthand for a network rule target: one URL-shaped string instead of `protocol`, `domains` and `ports`.
//!
//! ```text
//! https://api.github.com            https://*.github.com:8443
//! tcp://db.example.org:5432         tcp://10.20.0.0/16:5432,5433      udp://162.159.200.1:123
//! internet                          tcp://internet:443
//! tcp://host.cdsbx.internal:8080    tcp://web.peer.cdsbx.internal:8080
//! ```
//!
//! [`expand`] turns a target into the long rule keys and [`shorten`] turns a long rule back into a target, so the
//! visual editor and the YAML editor can write whichever form the author prefers.
use serde_yaml::{Mapping, Value};

pub const HOST_NAME: &str = "host.cdsbx.internal";
pub const PEER_SUFFIX: &str = ".peer.cdsbx.internal";
/// What `internet` stands for: every public address. Private and reserved ranges stay unreachable.
pub const INTERNET: [&str; 2] = ["0.0.0.0/0", "::/0"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Https,
    Http,
    Tcp,
    Udp,
    Icmp,
    Any,
}

impl Scheme {
    pub fn name(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Any => "any",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "https" => Self::Https,
            "http" => Self::Http,
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "icmp" => Self::Icmp,
            "any" => Self::Any,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// A DNS name, `*.example.org` or a `$set`: matched by the broker.
    Name(String),
    /// An address or network: matched by the native firewall.
    Net(String),
    /// Every public address.
    Internet,
    /// The Windows host (`host.cdsbx.internal`).
    Local,
    /// A sibling sandbox (`NAME.peer.cdsbx.internal`).
    Peer(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Port {
    One(u16),
    Range(u16, u16),
}

impl Port {
    pub fn value(self) -> Value {
        match self {
            Self::One(p) => Value::Number(p.into()),
            Self::Range(a, b) => Value::String(format!("{a}-{b}")),
        }
    }
    pub fn text(self) -> String {
        match self {
            Self::One(p) => p.to_string(),
            Self::Range(a, b) => format!("{a}-{b}"),
        }
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        let number = |s: &str| -> Result<u16, String> {
            match s.trim().parse::<u16>() {
                Ok(n) if n > 0 => Ok(n),
                _ => Err(format!("{s:?} is not a port from 1 to 65535")),
            }
        };
        match text.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (number(a)?, number(b)?);
                if a > b {
                    return Err(format!("port range {text} runs backwards"));
                }
                Ok(if a == b { Self::One(a) } else { Self::Range(a, b) })
            }
            None => number(text).map(Self::One),
        }
    }
}

/// Ports from `443`, `"8000-8100"` or `"80,443"` as written in YAML.
pub fn ports_of(value: &Value) -> Result<Vec<Port>, String> {
    match value {
        Value::Number(n) => n
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n > 0)
            .map(|n| vec![Port::One(n)])
            .ok_or_else(|| format!("{n} is not a port from 1 to 65535")),
        Value::String(s) => s.split(',').map(Port::parse).collect(),
        Value::Sequence(items) => {
            let mut all = Vec::new();
            for item in items {
                all.extend(ports_of(item)?);
            }
            Ok(all)
        }
        _ => Err("ports are numbers such as 443 or ranges such as \"8000-8100\"".into()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub scheme: Scheme,
    pub host: Host,
    pub ports: Vec<Port>,
}

fn is_net(text: &str) -> bool {
    let (address, prefix) = match text.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (text, None),
    };
    let Ok(ip) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    prefix.is_none_or(|p| {
        p.parse::<u8>()
            .is_ok_and(|p| p <= if ip.is_ipv4() { 32 } else { 128 })
    })
}

fn classify(text: &str) -> Result<Host, String> {
    if text.eq_ignore_ascii_case("internet") {
        return Ok(Host::Internet);
    }
    if is_net(text) {
        return Ok(Host::Net(text.to_owned()));
    }
    let lower = text.to_ascii_lowercase();
    if lower == HOST_NAME {
        return Ok(Host::Local);
    }
    if let Some(peer) = lower.strip_suffix(PEER_SUFFIX) {
        if peer.is_empty() || peer.contains('.') {
            return Err(format!("a peer is written NAME{PEER_SUFFIX}"));
        }
        return Ok(Host::Peer(peer.to_owned()));
    }
    if text.contains('/') {
        return Err(
            "put URL paths in `paths:` (for example `paths: [/v1/*]` with `inspect: true`), not in the target".into(),
        );
    }
    if text.is_empty() || text.contains(char::is_whitespace) {
        return Err("expected a host name or address after the scheme".into());
    }
    Ok(Host::Name(text.to_owned()))
}

impl Target {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.eq_ignore_ascii_case("internet") {
            return Ok(Self {
                scheme: Scheme::Any,
                host: Host::Internet,
                ports: Vec::new(),
            });
        }
        let (scheme, rest) = text.split_once("://").ok_or_else(|| {
            format!("expected a URL such as https://api.example.org or tcp://10.0.0.5:5432, or `internet`; got {text:?}")
        })?;
        let scheme = Scheme::parse(&scheme.to_ascii_lowercase()).ok_or_else(|| {
            format!("unknown scheme {scheme:?}; use https, http, tcp, udp, icmp or any")
        })?;
        let (host, ports) = if let Some(inner) = rest.strip_prefix('[') {
            let (inner, tail) = inner
                .split_once(']')
                .ok_or("an IPv6 address needs its closing ]")?;
            let ports = match tail {
                "" => None,
                _ => Some(tail.strip_prefix(':').ok_or("expected :PORTS after the ]")?),
            };
            (inner, ports)
        } else {
            match rest.split_once(':') {
                Some((host, ports)) => (host, Some(ports)),
                None => (rest, None),
            }
        };
        let ports = match ports {
            Some("") => return Err("expected ports after the colon, for example :443".into()),
            Some(p) if p.contains(':') => return Err("too many colons; write IPv6 as [2001:db8::]:443".into()),
            Some(p) => p.split(',').map(Port::parse).collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        let host = classify(host)?;
        let target = Self { scheme, host, ports };
        target.check()?;
        Ok(target)
    }

    fn check(&self) -> Result<(), String> {
        let name = self.scheme.name();
        match (&self.scheme, &self.host) {
            (Scheme::Https | Scheme::Http, Host::Name(_)) => Ok(()),
            (Scheme::Https | Scheme::Http, Host::Net(_) | Host::Internet) => Err(format!(
                "{name}:// matches DNS names; for addresses use tcp://ADDRESS:PORT"
            )),
            (Scheme::Https | Scheme::Http, Host::Local | Host::Peer(_)) => {
                Err(format!("the host and peers are reached over tcp://, not {name}://"))
            }
            (Scheme::Tcp, Host::Local | Host::Peer(_)) if self.ports.is_empty() => {
                Err("the host and peers need explicit ports, for example :8080".into())
            }
            (Scheme::Tcp, _) => Ok(()),
            // Only a deny can name a host for every protocol; `desugar` refuses it for an allow.
            (Scheme::Any, Host::Name(_)) => Ok(()),
            (_, Host::Net(_) | Host::Internet) => Ok(()),
            (_, Host::Name(_)) => Err(format!(
                "{name}:// needs IP addresses; names are matched by the broker, which relays https, http and tcp"
            )),
            (_, Host::Local | Host::Peer(_)) => {
                Err("the host and peers are reached over tcp://".into())
            }
        }
    }

    pub fn format(&self) -> String {
        let ports = if self.ports.is_empty() {
            String::new()
        } else {
            format!(
                ":{}",
                self.ports.iter().map(|p| p.text()).collect::<Vec<_>>().join(",")
            )
        };
        let host = match &self.host {
            Host::Internet if self.scheme == Scheme::Any && ports.is_empty() => {
                return "internet".into()
            }
            Host::Internet => "internet".to_owned(),
            Host::Name(n) | Host::Net(n) if n.contains(':') => format!("[{n}]"),
            Host::Name(n) | Host::Net(n) => n.clone(),
            Host::Local => HOST_NAME.to_owned(),
            Host::Peer(p) => format!("{p}{PEER_SUFFIX}"),
        };
        format!("{}://{host}{ports}", self.scheme.name())
    }
}

#[derive(PartialEq)]
enum Family {
    Names,
    Nets,
    Local,
    Peers,
}

fn family(host: &Host) -> Family {
    match host {
        Host::Name(_) => Family::Names,
        Host::Net(_) | Host::Internet => Family::Nets,
        Host::Local => Family::Local,
        Host::Peer(_) => Family::Peers,
    }
}

fn list(items: impl IntoIterator<Item = String>) -> Value {
    Value::Sequence(items.into_iter().map(Value::String).collect())
}

/// The long rule keys for a list of targets that share a scheme, ports and kind of host.
pub fn expand(targets: &[Target]) -> Result<Mapping, String> {
    let first = targets.first().ok_or("expected at least one target")?;
    for t in targets {
        if t.scheme != first.scheme || t.ports != first.ports || family(&t.host) != family(&first.host) {
            return Err(format!(
                "targets in one rule share a scheme, ports and kind of host; {} and {} differ, so write them as separate rules",
                first.format(),
                t.format()
            ));
        }
    }
    let mut rule = Mapping::new();
    let protocol = |rule: &mut Mapping, scheme: Scheme| {
        if scheme != Scheme::Any {
            rule.insert("protocol".into(), scheme.name().into());
        }
    };
    match family(&first.host) {
        Family::Names => {
            protocol(&mut rule, first.scheme);
            rule.insert(
                "domains".into(),
                list(targets.iter().map(|t| match &t.host {
                    Host::Name(n) => n.clone(),
                    _ => unreachable!("one family"),
                })),
            );
        }
        Family::Nets => {
            protocol(&mut rule, first.scheme);
            let mut nets: Vec<String> = Vec::new();
            for t in targets {
                match &t.host {
                    Host::Net(n) => nets.push(n.clone()),
                    _ => nets.extend(INTERNET.map(String::from)),
                }
            }
            nets.dedup();
            rule.insert("destinations".into(), list(nets));
        }
        Family::Local => {
            protocol(&mut rule, Scheme::Tcp);
            rule.insert("host".into(), true.into());
        }
        Family::Peers => {
            protocol(&mut rule, Scheme::Tcp);
            rule.insert(
                "peers".into(),
                list(targets.iter().map(|t| match &t.host {
                    Host::Peer(p) => p.clone(),
                    _ => unreachable!("one family"),
                })),
            );
        }
    }
    if !first.ports.is_empty() {
        rule.insert(
            "ports".into(),
            Value::Sequence(first.ports.iter().map(|p| p.value()).collect()),
        );
    }
    Ok(rule)
}

/// Keys that [`expand`] writes and [`shorten`] consumes; the other keys of a rule are modifiers and stay as they are.
pub const TARGET_KEYS: [&str; 6] = ["protocol", "domains", "destinations", "host", "peers", "ports"];

fn strings(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(s) => Some(vec![s.clone()]),
        Value::Sequence(items) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

/// The shorthand `allow:`/`deny:` form of a long rule, when it says nothing the shorthand cannot.
pub fn shorten(rule: &Mapping) -> Option<Mapping> {
    let action = rule.get("action")?.as_str()?;
    if !matches!(action, "allow" | "deny") {
        return None;
    }
    let get = |key: &str| rule.get(key);
    let ports = match get("ports") {
        Some(v) => ports_of(v).ok()?,
        None => Vec::new(),
    };
    let protocol = match get("protocol") {
        Some(v) => Some(Scheme::parse(v.as_str()?)?),
        None => None,
    };
    let kinds = ["domains", "destinations", "host", "peers"]
        .into_iter()
        .filter(|k| get(k).is_some())
        .count();
    if kinds != 1 {
        return None;
    }
    let hosts: Vec<(Scheme, Host)> = if let Some(v) = get("domains") {
        let scheme = match protocol {
            Some(scheme) => scheme,
            None if action == "deny" => Scheme::Any,
            None => return None,
        };
        strings(v)?
            .into_iter()
            .map(|d| (scheme, Host::Name(d)))
            .collect()
    } else if let Some(v) = get("destinations") {
        let nets = strings(v)?;
        let scheme = protocol.unwrap_or(Scheme::Any);
        if nets.len() == 2 && nets.iter().map(String::as_str).eq(INTERNET) {
            vec![(scheme, Host::Internet)]
        } else {
            nets.into_iter().map(|n| (scheme, Host::Net(n))).collect()
        }
    } else if let Some(v) = get("host") {
        if !v.as_bool()? {
            return None;
        }
        vec![(Scheme::Tcp, Host::Local)]
    } else if let Some(v) = get("peers") {
        strings(v)?
            .into_iter()
            .map(|p| (Scheme::Tcp, Host::Peer(p)))
            .collect()
    } else {
        return None;
    };
    if hosts.is_empty() {
        return None;
    }
    let targets: Vec<Target> = hosts
        .into_iter()
        .map(|(scheme, host)| Target {
            scheme,
            host,
            ports: ports.clone(),
        })
        .collect();
    // A rule that does not survive being written and read again keeps its long form.
    let texts: Vec<String> = targets.iter().map(Target::format).collect();
    let parsed: Vec<Target> = texts.iter().map(|t| Target::parse(t)).collect::<Result<_, _>>().ok()?;
    let mut back = expand(&parsed).ok()?;
    let mut original = Mapping::new();
    for key in TARGET_KEYS {
        if let Some(v) = get(key) {
            original.insert(key.into(), v.clone());
        }
    }
    normalise(&mut back);
    normalise(&mut original);
    if back != original {
        return None;
    }
    let mut short = Mapping::new();
    if let Some(name) = rule.get("name") {
        short.insert("name".into(), name.clone());
    }
    short.insert(
        action.into(),
        if texts.len() == 1 {
            Value::String(texts.into_iter().next().expect("one"))
        } else {
            list(texts)
        },
    );
    for (k, v) in rule {
        let key = k.as_str().unwrap_or_default();
        if key != "action" && key != "name" && !TARGET_KEYS.contains(&key) {
            short.insert(k.clone(), v.clone());
        }
    }
    Some(short)
}

/// Scalars become one-item lists, so two spellings of the same rule compare equal.
fn normalise(rule: &mut Mapping) {
    for key in ["domains", "destinations", "peers", "ports"] {
        if let Some(v) = rule.get_mut(key) {
            if !v.is_sequence() {
                *v = Value::Sequence(vec![v.clone()]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(text: &str) -> Mapping {
        serde_yaml::from_str(text).unwrap()
    }

    fn long(target: &str) -> Mapping {
        expand(&[Target::parse(target).unwrap()]).unwrap()
    }

    #[test]
    fn urls_expand_to_the_long_keys() {
        assert_eq!(long("https://api.github.com"), rule("{protocol: https, domains: [api.github.com]}"));
        assert_eq!(long("https://*.example.org:8443"), rule("{protocol: https, domains: ['*.example.org'], ports: [8443]}"));
        assert_eq!(long("tcp://db.example.org:5432"), rule("{protocol: tcp, domains: [db.example.org], ports: [5432]}"));
        assert_eq!(long("tcp://10.20.0.0/16:5432,8000-8100"), rule("{protocol: tcp, destinations: [10.20.0.0/16], ports: [5432, '8000-8100']}"));
        assert_eq!(long("udp://162.159.200.1:123"), rule("{protocol: udp, destinations: [162.159.200.1], ports: [123]}"));
        assert_eq!(long("tcp://[2001:db8::/32]:443"), rule("{protocol: tcp, destinations: ['2001:db8::/32'], ports: [443]}"));
        assert_eq!(long("internet"), rule("{destinations: [0.0.0.0/0, '::/0']}"));
        assert_eq!(long("tcp://internet:443"), rule("{protocol: tcp, destinations: [0.0.0.0/0, '::/0'], ports: [443]}"));
        assert_eq!(long("tcp://host.cdsbx.internal:8080"), rule("{protocol: tcp, host: true, ports: [8080]}"));
        assert_eq!(long("tcp://web.peer.cdsbx.internal:8080"), rule("{protocol: tcp, peers: [web], ports: [8080]}"));
        assert_eq!(long("https://$feeds"), rule("{protocol: https, domains: ['$feeds']}"));
    }

    #[test]
    fn mistakes_say_what_to_write() {
        for (text, needle) in [
            ("api.github.com", "expected a URL"),
            ("ftp://a.org", "unknown scheme"),
            ("https://a.org/v1/*", "`paths:`"),
            ("https://10.0.0.5", "for addresses use tcp://"),
            ("udp://a.org:53", "needs IP addresses"),
            ("tcp://host.cdsbx.internal", "explicit ports"),
            ("tcp://a.org:0", "port"),
            ("tcp://a.org:9-1", "backwards"),
            ("tcp://a.org:", "expected ports"),
            ("https://internet", "for addresses"),
            ("tcp://x.y.peer.cdsbx.internal:1", "NAME.peer"),
        ] {
            let err = Target::parse(text).unwrap_err();
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn a_list_of_targets_shares_scheme_and_ports() {
        let a = Target::parse("https://a.org").unwrap();
        let b = Target::parse("https://b.org").unwrap();
        assert_eq!(expand(&[a.clone(), b]).unwrap(), rule("{protocol: https, domains: [a.org, b.org]}"));
        let err = expand(&[a, Target::parse("tcp://b.org:22").unwrap()]).unwrap_err();
        assert!(err.contains("separate rules"), "{err}");
    }

    #[test]
    fn long_rules_shorten_and_come_back_unchanged() {
        for text in [
            "{action: allow, protocol: https, domains: [api.github.com]}",
            "{action: allow, protocol: https, domains: [a.org, b.org], methods: [GET]}",
            "{name: db, action: deny, protocol: tcp, destinations: [10.0.0.0/8], ports: [5432, '8000-8100'], private: true}",
            "{action: allow, destinations: [0.0.0.0/0, '::/0']}",
            "{action: allow, protocol: tcp, destinations: [0.0.0.0/0, '::/0'], ports: [443]}",
            "{action: allow, protocol: tcp, host: true, ports: [8080]}",
            "{action: allow, protocol: tcp, peers: [web, db], ports: [8080]}",
            "{action: allow, protocol: udp, destinations: [162.159.200.1], ports: [123]}",
            "{action: allow, protocol: tcp, destinations: ['2001:db8::/32'], ports: [443]}",
        ] {
            let long = rule(text);
            let short = shorten(&long).unwrap_or_else(|| panic!("{text}"));
            let mut back = crate::network::desugar(&short, "rule").unwrap();
            let mut long = long;
            normalise(&mut back);
            normalise(&mut long);
            assert_eq!(back.len(), long.len(), "{text}");
            for (k, v) in &long {
                assert_eq!(back.get(k), Some(v), "{text}: {k:?}");
            }
        }
    }

    #[test]
    fn rules_the_shorthand_cannot_say_keep_their_long_form() {
        for text in [
            "{action: allow, protocol: https, domains: [git.example.org], destinations: [93.184.216.0/24]}",
            "{action: allow, protocol: tcp, domains: [a.org], ports: [0]}",
            "{action: allow}",
            "{action: audit, protocol: https, domains: [a.org]}",
            "{action: allow, protocol: https, domains: []}",
        ] {
            let Ok(long) = serde_yaml::from_str::<Mapping>(text) else { continue };
            assert!(shorten(&long).is_none(), "{text}");
        }
    }

    #[test]
    fn a_deny_can_name_a_host_for_every_protocol() {
        assert_eq!(long("any://ads.example.org"), rule("{domains: [ads.example.org]}"));
        let deny = rule("{action: deny, domains: ['*.tracker.example']}");
        let short = shorten(&deny).unwrap();
        assert_eq!(short, rule("{deny: 'any://*.tracker.example'}"));
        let mut back = crate::network::desugar(&short, "rule").unwrap();
        let mut deny = deny;
        normalise(&mut back);
        normalise(&mut deny);
        assert_eq!(back, deny);
        // An allow needs a protocol, so it keeps its long form and the shorthand is refused.
        assert!(shorten(&rule("{action: allow, domains: [a.org]}")).is_none());
        let err = crate::network::desugar(&rule("{allow: 'any://a.org'}"), "rule").unwrap_err();
        assert!(err.text().contains("only works in a `deny:`"), "{}", err.text());
    }

    #[test]
    fn targets_format_the_way_they_parse() {
        for text in [
            "https://api.github.com",
            "tcp://db:5432,5433",
            "tcp://10.0.0.0/8:443",
            "tcp://[2001:db8::/32]:443",
            "internet",
            "tcp://internet:443",
            "udp://internet:123",
            "tcp://host.cdsbx.internal:80",
            "tcp://web.peer.cdsbx.internal:80-90",
        ] {
            assert_eq!(Target::parse(text).unwrap().format(), text);
        }
    }
}
