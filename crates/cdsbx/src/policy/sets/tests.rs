use super::*;
use crate::policy::Policy;

#[test]
fn approval_shows_expanded_grants_and_rule_labels() -> Result<()> {
    let network = serde_yaml::from_str(
        r#"
mode: hybrid
sets:
  github: {feed: github-meta, domains: true}
  corp-db: {destinations: [10.20.40.15]}
  db-ports: {ports: [5432, "8000-8010"]}
  internal: {domains: [git.example.org]}
domains: [$github, extra.example.org]
rules:
  - {name: mirror, action: allow, protocol: https, domains: [$internal]}
  - {name: db, action: allow, protocol: tcp, private: true, destinations: [$corp-db], ports: [$db-ports]}
  - {name: other, action: deny, destinations: [10.20.40.0/24], except: [$corp-db]}
"#,
    )?;
    let policy = Policy::from_yaml(network)?;
    let text = policy.describe().join("\n");
    assert!(text.contains("github.com, api.github.com, extra.example.org"));
    assert!(text.contains("git.example.org") && text.contains("[mirror]"));
    assert!(text.contains("10.20.40.15/32 ports 5432, 8000-8010") && text.contains("[db]"));
    assert!(text.contains("except 10.20.40.15/32"));
    assert!(!text.contains('$'));
    Ok(())
}

#[test]
fn malformed_definitions_and_references_fail_without_io() {
    for spec in [
        "domains: [$missing]",
        "sets: {bad: {ports: [443]}}, domains: [$bad]",
        "sets: {bad: {domains: []}}, domains: [$bad]",
        "sets: {bad: {domains: [$bad]}}, domains: [$bad]",
        "sets: {bad: {domains: [true]}}, domains: [$bad]",
        "sets: {bad: {domains: [a.org], ports: [443]}}, domains: [$bad]",
        "sets: {bad: {domains: [a.org], typo: true}}, domains: [$bad]",
        "sets: {bad: {domains: [a.org]}}",
        "sets: {'bad name': {domains: [a.org]}}, domains: ['$bad name']",
        "sets: {bad: {destinations: [10.1.2.3/24]}}, rules: [{destinations: [$bad]}]",
        "sets: {bad: {ports: [0]}}, rules: [{ports: [$bad]}]",
        "sets: {bad: {feed: github-meta, domains: 'true'}}, domains: [$bad]",
        "sets: {bad: {feed: github-meta, domains: true, snapshot: a.json}}, domains: [$bad]",
        "sets: {bad: {feed: microsoft-365, domains: true}}, domains: [$bad]",
        "sets: {bad: {feed: github-meta, domains: true, sha256: unsupported}}, domains: [$bad]",
    ] {
        let mut network = serde_yaml::from_str(&format!("{{mode: hybrid, {spec}}}")).unwrap();
        assert!(
            expand_with(&mut network, |_| panic!("unexpected I/O")).is_err(),
            "{spec}"
        );
    }
    let repeated = vec!["$names"; 129].join(", ");
    let mut network = serde_yaml::from_str(&format!(
        "mode: hybrid\nsets: {{names: {{domains: [a.org, b.org]}}}}\ndomains: [{repeated}]"
    ))
    .unwrap();
    assert!(expand(&mut network).is_err());
}

fn fixture(def: &str, data: &[u8], rule: &str) -> Result<Value> {
    let pin = crate::hash(data)?;
    let mut network: Value = serde_yaml::from_str(&format!(
        "mode: hybrid\nsets: {{group: {{{def}, sha256: '{pin}'}}}}\nrules: [{{{rule}}}]"
    ))?;
    expand_with(&mut network, |_| Ok(data.to_vec()))?;
    assert!(network.get("sets").is_none());
    Ok(network["rules"][0].clone())
}

#[test]
fn selectors_expand_only_the_requested_provider_data() -> Result<()> {
    let github = br#"{"domains":{"website":["Git.example.org","git.example.org"],"other":["x.example.org"]}}"#;
    let git = fixture(
        "feed: github-meta, group: website, domains: true",
        github,
        "domains: [$group]",
    )?;
    assert_eq!(
        git["domains"],
        serde_yaml::from_str::<Value>("[git.example.org]")?
    );
    let tags = br#"{"values":[{"name":"AzureCloud.WestEurope","properties":{"addressPrefixes":["192.0.2.0/25","192.0.2.128/25"]}},{"name":"Other","properties":{"addressPrefixes":["10.0.0.1"]}}]}"#;
    let azure = fixture(
        "feed: azure-service-tags, tag: AzureCloud.WestEurope, destinations: true, snapshot: azure.json",
        tags, "destinations: [$group]",
    )?;
    assert_eq!(
        azure["destinations"],
        serde_yaml::from_str::<Value>("[192.0.2.0/24]")?
    );
    let office = br#"[{"serviceArea":"Exchange","urls":["*.mail.example.org"],"ips":["198.51.100.3"]},{"serviceArea":"Other","urls":["x.example.org"]}]"#;
    let ms = fixture(
        "feed: microsoft-365, service: Exchange, domains: true",
        office,
        "domains: [$group]",
    )?;
    assert_eq!(
        ms["domains"],
        serde_yaml::from_str::<Value>("['*.mail.example.org']")?
    );
    let ips = fixture(
        "feed: microsoft-365, destinations: true",
        office,
        "destinations: [$group]",
    )?;
    assert_eq!(ips["destinations"][0], "198.51.100.3/32");
    assert!(fixture(
        "feed: microsoft-365, service: Missing, domains: true",
        office,
        "domains: [$group]"
    )
    .is_err());
    Ok(())
}

#[test]
fn threat_intel_must_not_create_grants_or_negate_a_deny() -> Result<()> {
    let source = "feed: threat-intel, snapshot: deny.txt, destinations: true";
    let data = b"# comment\n192.0.2.1\n";
    let deny = fixture(source, data, "action: deny, destinations: [$group]")?;
    assert_eq!(deny["destinations"][0], "192.0.2.1/32");
    assert!(fixture(source, data, "action: allow, destinations: [$group]").is_err());
    assert!(fixture(source, data, "action: deny, except: [$group]").is_err());
    assert!(fixture(source, b"# empty", "action: deny, destinations: [$group]").is_err());
    Ok(())
}
