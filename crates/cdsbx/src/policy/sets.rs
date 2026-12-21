//! Resolve hybrid policy sets to ordinary rule lists before validation and approval.
mod cache;
mod feed;

use super::{check_domain_rule, check_len, net::parse_net, Ports, MAX_RULES};
use anyhow::{bail, ensure, Context, Result};
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;

pub use cache::refresh;

const MAX_SETS: usize = 64;
const MAX_FEEDS: usize = 8;

struct Set {
    field: &'static str,
    values: Vec<Value>,
    deny_only: bool,
    used: bool,
}

fn label(name: &str) -> Result<()> {
    ensure!(
        (1..=64).contains(&name.len())
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "expected a 1-64 character label starting with a letter or digit, using ASCII letters, digits, '-', '_' or '.'"
    );
    Ok(())
}

fn take_string(map: &mut Mapping, key: &str) -> Result<Option<String>> {
    match map.remove(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => bail!("{key} must be a string"),
    }
}

fn validate(field: &str, value: &Value) -> Result<()> {
    match (field, value) {
        ("domains", Value::String(s)) => check_domain_rule(s)?,
        ("destinations" | "except", Value::String(s)) => {
            parse_net(s)?;
        }
        ("ports", Value::Number(_) | Value::String(_)) => {
            serde_yaml::from_value::<Ports>(value.clone())?;
        }
        _ => bail!("invalid {field} entry"),
    }
    Ok(())
}

fn definition(value: Value, load: &mut impl FnMut(&feed::Feed) -> Result<Vec<u8>>) -> Result<Set> {
    let Value::Mapping(mut map) = value else {
        bail!("expected a set mapping");
    };
    let (field, items) = ["domains", "destinations", "ports"]
        .into_iter()
        .find_map(|key| map.remove(key).map(|v| (key, v)))
        .context("choose one of domains, destinations or ports")?;
    let (values, deny_only) = match items {
        Value::Sequence(items) => {
            ensure!(map.is_empty(), "unexpected key in literal set");
            (items, false)
        }
        Value::Bool(true) => feed::resolve(field, map, load)?,
        _ => bail!("expected a non-empty list or a feed with {field}: true"),
    };
    ensure!(!values.is_empty(), "{field} set is empty");
    check_len(values.len(), field)?;
    for item in &values {
        validate(field, item)?;
    }
    Ok(Set {
        field,
        values,
        deny_only,
        used: false,
    })
}

fn replace(
    map: &mut Mapping,
    field: &str,
    sets: &mut BTreeMap<String, Set>,
    deny: bool,
    at: &str,
) -> Result<()> {
    let Some(value) = map.get_mut(field) else {
        return Ok(());
    };
    let Value::Sequence(items) = value else {
        bail!("{at}.{field} must be a list");
    };
    let path = format!("{at}.{field}");
    check_len(items.len(), &path)?;
    let mut out = Vec::new();
    for item in std::mem::take(items) {
        let reference = match &item {
            Value::String(s) => s.strip_prefix('$'),
            _ => None,
        };
        if let Some(name) = reference {
            label(name).with_context(|| path.clone())?;
            let set = sets
                .get_mut(name)
                .with_context(|| format!("{path}: unknown set ${name}"))?;
            ensure!(
                set.field == field || (field == "except" && set.field == "destinations"),
                "{path}: ${name} is a {} set",
                set.field
            );
            ensure!(
                !set.deny_only || (deny && field != "except"),
                "{path}: threat-intel set ${name} requires a direct deny rule"
            );
            check_len(out.len() + set.values.len(), &path)?;
            out.extend_from_slice(&set.values);
            set.used = true;
        } else {
            validate(field, &item).with_context(|| path.clone())?;
            out.push(item);
        }
    }
    check_len(out.len(), &path)?;
    *items = out;
    Ok(())
}

fn expand_with(
    network: &mut Value,
    mut load: impl FnMut(&feed::Feed) -> Result<Vec<u8>>,
) -> Result<()> {
    let Value::Mapping(network) = network else {
        bail!("network must be a mapping");
    };
    ensure!(
        matches!(network.get("mode"), Some(Value::String(s)) if s == "hybrid"),
        "network.sets requires mode: hybrid"
    );
    let mut sets = BTreeMap::new();
    if let Some(definitions) = network.remove("sets") {
        let Value::Mapping(definitions) = definitions else {
            bail!("network.sets must be a mapping");
        };
        ensure!(
            (1..=MAX_SETS).contains(&definitions.len()),
            "network.sets requires 1-{MAX_SETS} sets"
        );
        ensure!(
            definitions
                .values()
                .filter(|v| v.get("feed").is_some())
                .count()
                <= MAX_FEEDS,
            "at most {MAX_FEEDS} feeds per policy"
        );
        for (name, value) in definitions {
            let Value::String(name) = name else {
                bail!("network.sets keys must be strings");
            };
            label(&name).context("network.sets")?;
            let set =
                definition(value, &mut load).with_context(|| format!("network.sets.{name}"))?;
            sets.insert(name, set);
        }
    }
    replace(network, "domains", &mut sets, false, "network")?;
    if let Some(value) = network.get_mut("rules") {
        let Value::Sequence(rules) = value else {
            bail!("network.rules must be a list");
        };
        ensure!(rules.len() <= MAX_RULES, "too many network.rules");
        for (i, rule) in rules.iter_mut().enumerate() {
            let Value::Mapping(rule) = rule else {
                bail!("network.rules[{i}] must be a mapping");
            };
            let deny = matches!(rule.get("action"), Some(Value::String(s)) if s == "deny");
            for field in ["domains", "destinations", "except", "ports"] {
                replace(rule, field, &mut sets, deny, &format!("network.rules[{i}]"))?;
            }
        }
    }
    for (name, set) in sets {
        ensure!(set.used, "network.sets.{name} is unused");
    }
    Ok(())
}

/// Parsing never reads a policy-specified path or opens a network connection.
pub(super) fn expand(network: &mut Value) -> Result<()> {
    expand_with(network, |feed| cache::read(&cache::directory()?, &feed.pin))
}

#[cfg(test)]
mod tests;
