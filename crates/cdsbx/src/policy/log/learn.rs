use super::{read_file, BrokerProtocol, EventAction, NetworkEvent, LOG, ROTATED};
use crate::policy::{broker, domain, http, hybrid, net, MAX_RULES};
use anyhow::{ensure, Result};
use serde_json::json;
use std::{collections::BTreeSet, path::Path};

#[derive(Eq, PartialEq, Ord, PartialOrd)]
enum Grant {
    Https(String),
    Http(String, String, String),
}

fn candidate(event: NetworkEvent) -> Option<Grant> {
    if event.action != EventAction::WouldDeny
        || event.rule.as_deref().is_some_and(|rule| rule != "default")
    {
        return None;
    }
    let host = event.host?.to_ascii_lowercase();
    if !domain(&host)
        || host.ends_with(".cdsbx.internal")
        || hybrid::blocked_name(&host)
        || event
            .address
            .into_iter()
            .chain(event.resolved)
            .any(|ip| net::classify(ip) != net::Class::Public || hybrid::blocked_ip(ip))
    {
        return None;
    }
    // Only these two public web cases are eligible for audit-mode fallback. Never infer
    // a tunnel from malformed HTTP, or lose a method/path constraint to make a rule fit.
    match (event.protocol?, event.port?) {
        (BrokerProtocol::Https, 443)
            if event.method.is_none()
                && event.path.is_none()
                && event
                    .sni
                    .as_deref()
                    .is_none_or(|s| s.eq_ignore_ascii_case(&host)) =>
        {
            Some(Grant::Https(host))
        }
        (BrokerProtocol::Http, 80) if event.sni.is_none() => {
            let method = event.method?;
            let path = event.path?;
            broker::check_method(&method).ok()?;
            http::check_pattern(&path).ok()?;
            (!path.contains('*')).then_some(Grant::Http(host, method, path))
        }
        _ => None,
    }
}

/// A proposed `network:` value, never applied. Only use complete records still present in
/// the two local broker logs; learning is independent of the optional SIEM export.
pub fn learn(dir: &Path) -> Result<serde_yaml::Value> {
    let mut grants = BTreeSet::new();
    for name in [ROTATED, LOG] {
        let (events, _) = read_file(&dir.join(name), 0)?;
        for grant in events.into_iter().filter_map(candidate) {
            grants.insert(grant);
            ensure!(
                grants.len() <= MAX_RULES,
                "more than {MAX_RULES} distinct observed rules; narrow the learning window"
            );
        }
    }
    if grants.is_empty() {
        return Ok(serde_yaml::to_value(json!({"mode": "none"}))?);
    }
    let rules: Vec<_> = grants
        .into_iter()
        .map(|grant| match grant {
            Grant::Https(host) => json!({
                "action": "allow", "protocol": "https", "domains": [host], "ports": [443]
            }),
            Grant::Http(host, method, path) => json!({
                "action": "allow", "protocol": "http", "domains": [host], "ports": [80],
                "methods": [method], "paths": [path]
            }),
        })
        .collect();
    Ok(serde_yaml::to_value(json!({
        "mode": "brokered", "default": "deny", "rules": rules
    }))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use std::fs;

    #[test]
    fn proposes_only_exact_reviewable_web_grants_across_rotation() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(ROTATED), concat!(
            "{\"time\":1,\"action\":\"would-deny\",\"protocol\":\"https\",\"host\":\"API.example.org\",\"port\":443}\n",
            "{\"time\":2,\"action\":\"deny\",\"protocol\":\"https\",\"host\":\"blocked.example.org\",\"port\":443}\n",
        )).unwrap();
        fs::write(dir.path().join(LOG), br#"not json
{"time":3,"action":"would-deny","protocol":"https","host":"api.example.org","port":443}
{"time":4,"action":"would-deny","protocol":"http","host":"web.example.org","port":80,"method":"GET","path":"/one"}
{"time":5,"action":"would-deny","protocol":"http","host":"web.example.org","port":80,"method":"POST","path":"/two"}
{"time":6,"action":"would-deny","protocol":"https","host":"partial.example.org","port":443}"#).unwrap();
        let proposal = learn(dir.path()).unwrap();
        let Policy::Brokered(policy) = Policy::from_yaml(proposal).unwrap() else {
            panic!("expected brokered proposal")
        };
        assert_eq!(policy.default, crate::policy::Action::Deny);
        assert_eq!(policy.rules.len(), 3);
        assert_eq!(policy.rules[0].domains, ["api.example.org"]);
        assert_eq!(policy.rules[1].methods, ["GET"]);
        assert_eq!(policy.rules[1].paths, ["/one"]);
        assert_eq!(policy.rules[2].methods, ["POST"]);
        assert_eq!(policy.rules[2].paths, ["/two"]);
    }

    #[test]
    fn malformed_or_protected_destinations_never_become_grants() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(LOG), br#"{"time":1,"action":"would-deny","protocol":"https","host":"*.example.org","port":443}
{"time":2,"action":"would-deny","protocol":"https","host":"1.2.3.4","port":443}
{"time":3,"action":"would-deny","protocol":"https","host":"private.example.org","port":443,"resolved":["127.0.0.1"]}
{"time":4,"action":"would-deny","protocol":"https","host":"api.example.org","port":443,"sni":"other.example.org"}
{"time":5,"action":"would-deny","protocol":"http","host":"web.example.org","port":80,"method":"GET","path":"/one*"}
{"time":6,"action":"would-deny","protocol":"http","host":"web.example.org","port":80,"method":"GET","path":"/?token=x"}
{"time":7,"action":"would-deny","protocol":"http","host":"web.example.org","port":80,"method":"GET"}
{"time":8,"action":"would-deny","protocol":"tcp","host":"web.example.org","port":22}
{"time":9,"action":"would-deny","protocol":"https","host":"dns.google","port":443}
"#).unwrap();
        assert_eq!(
            Policy::from_yaml(learn(dir.path()).unwrap()).unwrap(),
            Policy::None
        );
    }
}
