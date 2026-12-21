//! Machine policy is authoritative; the copy in a sandbox is never a trust anchor.
use super::{
    domain_matches, Action, BrokerRule, Enforcement, FirewallRule, Hybrid, HybridDns, Policy, Ports,
};
use anyhow::{bail, ensure, Result};
use ipnet::IpNet;

#[cfg(windows)]
fn read() -> Result<Option<Policy>> {
    use anyhow::Context;
    use std::{io, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS},
        System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
            KEY_QUERY_VALUE, KEY_WOW64_64KEY, REG_SZ,
        },
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0) };
        }
    }

    impl Key {
        fn value(&self, name: &str) -> Result<Option<String>> {
            let field = wide(name);
            let mut kind = 0;
            let mut size = 0;
            let status = unsafe {
                RegQueryValueExW(
                    self.0,
                    field.as_ptr(),
                    null_mut(),
                    &mut kind,
                    null_mut(),
                    &mut size,
                )
            };
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if status != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(status as i32)).context(name.to_owned());
            }
            ensure!(
                kind == REG_SZ && (2..=1_048_576).contains(&size) && size % 2 == 0,
                "{name} must be REG_SZ of at most 1 MiB"
            );
            let mut data = vec![0u16; size as usize / 2];
            let status = unsafe {
                RegQueryValueExW(
                    self.0,
                    field.as_ptr(),
                    null_mut(),
                    &mut kind,
                    data.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(status as i32)).context(name.to_owned());
            }
            ensure!(
                kind == REG_SZ
                    && size as usize == data.len() * 2
                    && data.pop() == Some(0)
                    && !data.contains(&0),
                "{name} changed during the read or is not a single terminated REG_SZ"
            );
            Ok(Some(String::from_utf16(&data).context(name.to_owned())?))
        }
    }

    let mut handle = null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide(r"SOFTWARE\Policies\cdsbx").as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut handle,
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(status as i32))
            .context("opening HKLM cdsbx policy");
    }
    let key = Key(handle);
    let text = key
        .value("NetworkPolicy")?
        .context("missing HKLM cdsbx NetworkPolicy")?;
    let pin = key.value("NetworkPolicyPublicKey")?;
    let signature = key.value("NetworkPolicySignature")?;
    document(&text, pin.as_deref(), signature.as_deref())
        .map(Some)
        .context("invalid HKLM cdsbx NetworkPolicy")
}

#[cfg(not(windows))]
fn read() -> Result<Option<Policy>> {
    Ok(None)
}

#[cfg(any(windows, test))]
fn document(text: &str, pin: Option<&str>, signature: Option<&str>) -> Result<Policy> {
    use anyhow::Context;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ring::signature::{UnparsedPublicKey, ED25519};
    use sha2::{Digest, Sha256};

    match (pin, signature) {
        (None, None) => {}
        (Some(key), Some(sig)) => {
            let key = STANDARD
                .decode(key)
                .context("invalid NetworkPolicyPublicKey")?;
            let sig = STANDARD
                .decode(sig)
                .context("invalid NetworkPolicySignature")?;
            UnparsedPublicKey::new(&ED25519, key)
                .verify(text.as_bytes(), &sig)
                .map_err(|_| anyhow::anyhow!("invalid Ed25519 network policy signature"))?;
        }
        _ => bail!("NetworkPolicyPublicKey and NetworkPolicySignature must be supplied together"),
    }

    let mut doc: serde_yaml::Mapping = serde_yaml::from_str(text)?;
    ensure!(
        doc.len() == 2 && doc.get("version").and_then(|v| v.as_u64()) == Some(1),
        "managed policy requires only version: 1 and network"
    );
    let network = doc.remove("network").context("missing managed network")?;
    // Never consult a user's feed cache to interpret a machine authority.
    ensure!(
        network.is_mapping() && network.get("sets").is_none() && network.get("tests").is_none(),
        "use self-contained managed rules without sets or tests"
    );
    let mut policy = super::yaml::parse(network)?;
    policy.validate()?;
    let Policy::Hybrid(h) = &mut policy else {
        ensure!(
            policy == Policy::None,
            "managed policy requires mode: hybrid or none"
        );
        return Ok(policy);
    };
    ensure!(
        h.enforce == Enforcement::Enforce,
        "managed policy cannot use audit mode"
    );
    let hash = Sha256::digest(serde_json::to_vec(&(text, pin, &*h))?);
    h.managed_hash = Some(format!("{hash:x}"));
    let label = |kind: &str, i: usize, name: &mut Option<String>| {
        let mut s = format!("org.{kind}.{i}.{}", name.as_deref().unwrap_or("deny"));
        s.truncate(64); // Rule names were validated as ASCII.
        *name = Some(s);
    };
    for (i, rule) in h.broker.rules.iter_mut().enumerate() {
        if rule.action == Action::Deny {
            label("broker", i, &mut rule.name);
        }
    }
    for (i, rule) in h.firewall.rules.iter_mut().enumerate() {
        if rule.action == Action::Deny {
            label("ip", i, &mut rule.name);
        }
    }
    Ok(policy)
}

pub(super) fn merge(policy: &mut Policy) -> Result<()> {
    if policy.online() {
        resolve(policy, read()?.as_ref())?;
    }
    Ok(())
}

pub(super) fn check(policy: &Policy) -> Result<()> {
    if policy.online() {
        check_against(policy, read()?.as_ref())?;
    }
    Ok(())
}

fn check_against(policy: &Policy, org: Option<&Policy>) -> Result<()> {
    if org.is_none() {
        return check_origin(policy, None);
    }
    let mut effective = policy.clone();
    resolve(&mut effective, org)?;
    ensure!(
        effective == *policy,
        "stored policy lacks current organization restrictions; resolve it again"
    );
    Ok(())
}

fn resolve(policy: &mut Policy, org: Option<&Policy>) -> Result<()> {
    if *policy == Policy::None {
        return Ok(());
    }
    let managed = match org {
        Some(parent @ Policy::Hybrid(h)) => {
            restrict(parent, policy)?;
            Some(h)
        }
        Some(_) => bail!("organization requires mode: none"),
        None => None,
    };
    check_origin(policy, managed)
}

fn check_origin(policy: &Policy, managed: Option<&Hybrid>) -> Result<()> {
    if let Policy::Hybrid(h) = policy {
        ensure!(
            managed.is_some() || h.managed_hash.is_none(),
            "stored policy was managed; resolve it again"
        );
        let reserved =
            |name: &Option<String>| name.as_deref().is_some_and(|s| s.starts_with("org."));
        ensure!(
            h.broker.rules.iter().all(|r| !reserved(&r.name)
                || (r.action == Action::Deny
                    && managed.is_some_and(|p| p.broker.rules.contains(r))))
                && h.firewall.rules.iter().all(|r| !reserved(&r.name)
                    || (r.action == Action::Deny
                        && managed.is_some_and(|p| p.firewall.rules.contains(r)))),
            "the org. rule prefix is reserved for organization denies"
        );
    }
    Ok(())
}

fn inherit<T: Clone + PartialEq>(parent: &[T], child: &mut Vec<T>, deny: impl Fn(&T) -> bool) {
    let mut floor: Vec<_> = parent.iter().filter(|r| deny(r)).cloned().collect();
    child.retain(|r| !floor.contains(r));
    floor.append(child);
    *child = floor;
}

/// Non-hybrid profiles (including the implicit offline default) do not establish a ceiling.
pub(super) fn restrict(parent: &Policy, child: &mut Policy) -> Result<()> {
    let Policy::Hybrid(parent) = parent else {
        return Ok(());
    };
    if *child == Policy::None {
        return Ok(());
    }
    let Policy::Hybrid(child) = child else {
        bail!("a hybrid network ceiling permits only hybrid or none");
    };
    ensure!(
        child.managed_hash.is_none() || child.managed_hash == parent.managed_hash,
        "organization policy changed; resolve the policy again"
    );
    ensure!(
        child.broker.default == Action::Deny
            && child.firewall.default == Action::Deny
            && child.enforce == Enforcement::Enforce,
        "network override requires enforced default deny"
    );
    ensure!(
        (child.dns == parent.dns || child.dns == HybridDns::Off || parent.dns == HybridDns::Open)
            && (!child.firewall.dns || parent.firewall.dns)
            && child.transparent == parent.transparent,
        "network override widens DNS or changes transparent routing"
    );
    ensure!(
        child.enterprise_roots == parent.enterprise_roots
            && child.upstream == parent.upstream
            && child.auth == parent.auth,
        "network override changes enterprise trust or proxy settings"
    );
    ensure!(
        (!parent.audit_log || child.audit_log)
            && (!parent.broker.logging.allowed || child.broker.logging.allowed)
            && (!parent.broker.logging.denied || child.broker.logging.denied),
        "network override disables required logging"
    );
    broker_grants(parent, child)?;
    for (i, grant) in child.firewall.rules.iter().enumerate() {
        if grant.action == Action::Allow {
            ensure!(
                parent
                    .firewall
                    .rules
                    .iter()
                    .any(|r| r.action == Action::Allow && covers_ip(r, grant)),
                "IP grant {i} exceeds the network ceiling"
            );
        }
    }
    inherit(&parent.broker.rules, &mut child.broker.rules, |r| {
        r.action == Action::Deny
    });
    inherit(&parent.firewall.rules, &mut child.firewall.rules, |r| {
        r.action == Action::Deny
    });
    child.managed_hash.clone_from(&parent.managed_hash);
    Ok(())
}

fn ports(parent: &[Ports], child: &[Ports]) -> bool {
    !child.is_empty()
        && child.iter().all(|c| {
            parent
                .iter()
                .any(|p| p.contains(c.first) && p.contains(c.last))
        })
}

fn destinations(parent: &[IpNet], child: &[IpNet]) -> bool {
    !child.is_empty()
        && child
            .iter()
            .all(|c| c.trunc() == *c && parent.iter().any(|p| p.contains(c)))
}

fn expires_within(parent: Option<&str>, child: Option<&str>) -> bool {
    use super::hybrid::expiry;
    match (parent, child) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(p), Some(c)) => matches!((expiry(p), expiry(c)), (Ok(end), Ok(t)) if t <= end),
    }
}

fn covers_ip(parent: &FirewallRule, child: &FirewallRule) -> bool {
    parent.protocol == child.protocol
        && parent.private == child.private
        && expires_within(parent.expires.as_deref(), child.expires.as_deref())
        && (parent.ports.is_empty() || ports(&parent.ports, &child.ports))
        && if parent.except.is_empty() {
            destinations(&parent.destinations, &child.destinations)
        } else {
            // Changing a destination can drop its native "except" holes.
            parent.destinations == child.destinations && parent.except == child.except
        }
}

fn broker_grants(parent: &Hybrid, child: &Hybrid) -> Result<()> {
    let grants = |r: &&BrokerRule| r.action == Action::Allow;
    let ceiling: Vec<_> = parent.broker.rules.iter().filter(grants).collect();
    let requested = child.broker.rules.iter().filter(grants);
    if requested.clone().eq(ceiling.iter().copied()) {
        return Ok(());
    }
    let mut used = vec![false; ceiling.len()];
    for (i, c) in requested.enumerate() {
        // First match chooses inspection, address vetting, expiry and limits. Removing
        // a narrower match must not expose a weaker fallback, even HTTPS -> raw TCP.
        let mut overlapping = ceiling.iter().enumerate().filter(|(_, p)| {
            c.domains.iter().any(|a| {
                p.domains
                    .iter()
                    .any(|b| domain_matches(a, b) || domain_matches(b, a))
            })
        });
        let Some((index, p)) = overlapping.next() else {
            bail!("broker grant {i} is outside the network ceiling");
        };
        ensure!(
            overlapping.next().is_none() && !used[index],
            "broker grant {i} splits or overlaps ceiling grants; retain the original grants or narrow unambiguous names"
        );
        used[index] = true;
        ensure!(
            c.domains
                .iter()
                .all(|d| p.domains.iter().any(|base| domain_matches(base, d)))
                && c.protocol == p.protocol
                && (c.ports == p.ports
                    || (child.dns != HybridDns::Policy && ports(&p.ports, &c.ports)))
                && c.methods == p.methods
                && c.paths == p.paths
                && c.private == p.private
                && c.host == p.host
                && c.peers == p.peers
                && (p.destinations.is_empty() || destinations(&p.destinations, &c.destinations))
                && c.inspection == p.inspection
                && expires_within(p.expires.as_deref(), c.expires.as_deref())
                && c.limits == p.limits
                && (p.limits.is_none() || c.name == p.name),
            "broker grant {i} exceeds or changes the network ceiling"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: &str = r#"
version: 1
network:
  mode: hybrid
  default: deny
  rules:
    - {action: allow, protocol: https, domains: ["*.example.org"]}
    - {action: deny, name: block, domains: [bad.example.org]}
    - {action: allow, protocol: tcp, destinations: [93.184.216.0/24], ports: ["8000-8010"]}
    - {action: deny, destinations: [93.184.216.20]}
"#;

    fn parse(network: &str) -> Policy {
        super::super::yaml::parse(serde_yaml::from_str(network).unwrap()).unwrap()
    }

    #[test]
    fn signed_machine_policy_requires_both_values_and_exact_bytes() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let pair = Ed25519KeyPair::from_seed_unchecked(&[0; 32]).unwrap();
        let pin = STANDARD.encode(pair.public_key());
        let sig = STANDARD.encode(pair.sign(ORG.as_bytes()));
        let signed = document(ORG, Some(&pin), Some(&sig)).unwrap();
        assert_ne!(signed, document(ORG, None, None).unwrap());
        assert!(document(&format!("{ORG}\n"), Some(&pin), Some(&sig)).is_err());
        assert!(document(ORG, Some(&pin), None).is_err());
        assert!(document(ORG, None, Some(&sig)).is_err());
        assert!(document(ORG, Some("!!"), Some(&sig)).is_err());
    }

    #[test]
    fn machine_floor_survives_multiple_overrides_and_stored_policy_is_rechecked() {
        let org = document(ORG, None, None).unwrap();
        let mut profile = parse(
            r#"
mode: hybrid
domains: [bad.example.org, git.example.org, api.example.org]
rules:
  - {action: deny, domains: [git.example.org]}
"#,
        );
        resolve(&mut profile, Some(&org)).unwrap();
        let mut project =
            parse("mode: hybrid\ndomains: [api.example.org, bad.example.org, git.example.org]");
        resolve(&mut project, Some(&org)).unwrap();
        restrict(&profile, &mut project).unwrap();
        check_against(&project, Some(&org)).unwrap();
        assert!(project.allows_https("api.example.org"));
        assert!(!project.allows_https("bad.example.org"));
        assert!(!project.allows_https("git.example.org"));
        assert!(check_against(&project, None).is_err());
        let changed = document(&format!("{ORG}\n"), None, None).unwrap();
        assert!(check_against(&project, Some(&changed)).is_err());
        let Policy::Hybrid(h) = &project else {
            panic!()
        };
        assert!(h.broker.rules[0]
            .name
            .as_ref()
            .unwrap()
            .starts_with("org.broker."));
        for edit in [
            (|h: &mut Hybrid| h.managed_hash = None) as fn(&mut Hybrid),
            |h| h.broker.rules.retain(|r| r.action == Action::Allow),
            |h| h.firewall.rules.clear(),
            |h| h.enforce = Enforcement::Audit,
            |h| h.broker.logging.denied = false,
            |h| {
                h.broker
                    .rules
                    .last_mut()
                    .unwrap()
                    .domains
                    .push("other.net".into())
            },
        ] {
            let mut tampered = h.clone();
            edit(&mut tampered);
            assert!(check_against(&Policy::Hybrid(tampered), Some(&org)).is_err());
        }
    }

    #[test]
    fn no_mode_switch_or_implicit_unlimited_grants() {
        let org = document(ORG, None, None).unwrap();
        let lockdown = document("version: 1\nnetwork: {mode: none}", None, None).unwrap();
        let mut legacy = Policy::Allowlist(vec!["api.example.org".into()]);
        restrict(&Policy::None, &mut legacy).unwrap();
        assert!(restrict(&org, &mut legacy).is_err());
        assert!(resolve(&mut legacy, Some(&org)).is_err());
        assert!(resolve(&mut org.clone(), Some(&lockdown)).is_err());
        resolve(&mut Policy::None, Some(&org)).unwrap();
        for doc in [
            "version: 2\nnetwork: {mode: none}",
            "version: 1\nnetwork: {mode: none}\nignored: true",
            "version: 1\nnetwork: {mode: denylist, domains: [bad.example.org]}",
            "version: 1\nnetwork: {mode: hybrid, enforce: audit, domains: [example.org]}",
            "version: 1\nnetwork: {mode: hybrid, rules: [{action: deny, domains: [bad.example.org]}]}",
        ] {
            assert!(document(doc, None, None).is_err());
        }
    }

    #[test]
    fn grants_must_fit_one_ceiling_without_unmasking_fallbacks() {
        let org = document(ORG, None, None).unwrap();
        let ip = parse("mode: hybrid\nrules: [{action: allow, protocol: tcp, destinations: [93.184.216.3], ports: [8001]}]");
        resolve(&mut ip.clone(), Some(&org)).unwrap();
        let with_hole = document(
            &ORG.replace("ports:", "except: [93.184.216.3], ports:"),
            None,
            None,
        )
        .unwrap();
        assert!(resolve(&mut ip.clone(), Some(&with_hole)).is_err());
        for text in [
            "mode: hybrid\ndomains: [example.org]",
            "mode: hybrid\ndomains: [otherexample.org]",
            "mode: hybrid\ndns: open\ndomains: [api.example.org]",
            "mode: hybrid\nrules: [{action: allow, protocol: https, domains: [api.example.org], ports: [8443]}]",
            "mode: hybrid\nrules: [{action: allow, protocol: tcp, destinations: [93.184.216.3]}]",
            "mode: hybrid\nrules: [{action: allow, protocol: tcp, destinations: [93.184.216.3], ports: [8011]}]",
        ] {
            assert!(resolve(&mut parse(text), Some(&org)).is_err(), "{text}");
        }
        let parent = parse(
            r#"
mode: hybrid
rules:
  - {action: allow, protocol: https, domains: [api.example.org], inspect: true}
  - {action: allow, protocol: tcp, domains: ["*.example.org"], ports: [443]}
"#,
        );
        let mut fallback = parse("mode: hybrid\nrules: [{action: allow, protocol: tcp, domains: [api.example.org], ports: [443]}]");
        assert!(restrict(&parent, &mut fallback).is_err());
    }

    #[test]
    fn an_override_can_shorten_but_not_remove_expiry_or_split_a_quota() {
        let network = r#"
mode: hybrid
rules:
  - name: api
    action: allow
    protocol: https
    domains: ["*.example.org"]
    expires: 2030-01-01
    limits: {requestsPerMinute: 10}
"#;
        let parent = parse(network);
        let mut shorter = parse(&network.replace("2030-01-01", "2029-01-01"));
        restrict(&parent, &mut shorter).unwrap();
        let Policy::Hybrid(h) = &mut shorter else {
            panic!()
        };
        let mut extended = h.clone();
        extended.broker.rules[0].expires = None;
        assert!(restrict(&parent, &mut Policy::Hybrid(extended)).is_err());
        let mut split = h.broker.rules[0].clone();
        split.domains = vec!["api.example.org".into()];
        h.broker.rules[0].domains = vec!["git.example.org".into()];
        h.broker.rules.push(split);
        assert!(restrict(&parent, &mut shorter).is_err());
    }
}
