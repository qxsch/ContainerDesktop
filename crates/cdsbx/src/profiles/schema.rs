//! JSON Schema for the input types, not the serialized approval/config records. Serde
//! supplies the wire types and names. The editor metadata adds descriptions and the
//! spellings accepted before deserialization; the remaining constraints are semantic.
mod derive;

use super::{Project, Recipe};
use crate::{policy, validate::FileKind};
use anyhow::Result;
use cdsbx_spec::{
    credential::{self, Grants, Provider, FORBIDDEN_HEADERS, FORBIDDEN_PREFIXES, MAX_CREDENTIALS, MAX_SCOPES},
    network::{CALL_KEYS, MAX_ADDRESSES},
    schema::{self, Field, Node, Ty},
    scope::METHODS,
    target::TARGET_KEYS,
};
use derive::schema_for;
use serde_json::{json, Value};

const NAME: &str = "^[a-z0-9-]{1,48}$";
/// A credential name: the same characters as `NAME`, never starting or ending with `-`.
const CREDENTIAL: &str = "^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$";
/// An environment variable name, as `env:` takes it.
const ENV: &str = "^[A-Za-z_][A-Za-z0-9_]{0,127}$";
/// A date as `expires:` takes it. The calendar is checked by `cdsbx validate`.
const DATE: &str = "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$";
/// A path pattern: literal segments, `*` for one segment, a last `**` for everything below.
const PATH: &str = "^/[A-Za-z0-9._~:*/-]*$";
/// A query parameter name.
const QUERY_NAME: &str = "^[A-Za-z0-9._~-]{1,64}$";
/// A fully qualified folder: a drive such as `C:\` or `\\?\C:\`, or a leading `/`.
const FOLDER: &str = r"^(?:[A-Za-z]:[\\/]|\\\\\?\\[A-Za-z]:[\\/]|/)";
const DURATION: &str = "^[+]?0*[1-9][0-9]*[smhd]$";
const PORT: &str =
    "^(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$";

fn annotate(object: &mut Value, fields: &[Field]) {
    let properties = object["properties"].as_object_mut().expect("struct schema");
    for (key, value) in properties {
        let Some(field) = fields.iter().find(|f| f.name == key) else {
            continue;
        };
        match field.node {
            Node::Map(children) => annotate(value, children),
            Node::List(item) | Node::Dict(item) => {
                if let Node::Map(children) = item {
                    let child = if matches!(field.node, Node::List(_)) {
                        "items"
                    } else {
                        "additionalProperties"
                    };
                    annotate(&mut value[child], children);
                }
            }
            Node::Network => *value = json!({"$ref": "#/$defs/network"}),
            Node::Many(_) => {
                // A bound that a schema already sets, such as the addresses of a call, stays.
                if value.get("maxItems").is_none() {
                    value["maxItems"] = policy::MAX_ITEMS.into();
                }
                *value = json!({"anyOf": [value["items"], value]});
            }
            Node::Scalar(Ty::Enum(words)) if value.get("enum").is_none() => {
                value["enum"] = json!(words);
            }
            Node::Scalar(Ty::Words(words, aliases)) => {
                let mut values: Vec<_> = words.iter().map(|&w| Value::from(w)).collect();
                values.extend(aliases.iter().map(|(old, _)| match *old {
                    "true" => true.into(),
                    "false" => false.into(),
                    word => word.into(),
                }));
                *value = json!({"enum": values});
            }
            _ => {}
        }
        value["description"] = field.doc.into();
    }
    // Serde's visitor exposes Option but not #[serde(default)] or context-specific
    // requirements such as `target` on a mount vs. the main workspace.
    object["required"] = json!(fields
        .iter()
        .filter(|f| f.required)
        .map(|f| f.name)
        .collect::<Vec<_>>());
}

/// `GET` as `[gG][eE][tT]`: JSON Schema patterns have no case-insensitive flag, and the engine reads methods in any case.
/// Characters that are not letters stay as they are.
fn any_case(word: &str) -> String {
    word.chars()
        .map(|c| {
            if c.is_ascii_alphabetic() {
                format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase())
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// `GET`, or `GET|POST`: one or more methods a call or a scope can name, joined by `|` with no space around it.
fn methods_pattern() -> String {
    let one = format!("(?:{})", METHODS.map(any_case).join("|"));
    format!("{one}(?:\\|{one})*")
}

fn rule_schema(rule: &mut Value) -> Result<()> {
    let p = &mut rule["properties"];
    let inspection = schema_for::<policy::Inspection>()?;
    for (key, value) in inspection["properties"]
        .as_object()
        .expect("inspection fields")
    {
        p[key] = value.clone();
    }
    for key in ["headers", "content"] {
        p[key]["required"] = json!([]);
    }
    p["inject"] = json!({
        "type": "object", "additionalProperties": false, "required": ["credential"],
        "properties": {"credential": {"type": "string", "pattern": CREDENTIAL}}
    });
    p["limits"]["minProperties"] = 1.into();
    for limit in p["limits"]["properties"]
        .as_object_mut()
        .expect("limit fields")
        .values_mut()
    {
        limit["minimum"] = 1.into();
    }
    p["ports"]["items"] = port_or_range();
    p["name"]["pattern"] = "^[a-zA-Z0-9._ -]{1,64}$".into();
    // These keys are expanded by cdsbx-spec before the engine reads RuleSpec.
    for key in ["allow", "deny"] {
        p[key] = json!({"type": "array", "minItems": 1, "items": {
            "type": "string", "pattern": "^\\s*(?:[aA][nN][yY]|(?:[hH][tT][tT][pP][sS]?|[tT][cC][pP]|[uU][dD][pP]|[iI][cC][mM][pP]|[aA][nN][yY])://\\S.*)\\s*$"
        }});
    }
    // One address, or a list of them that share a host: the same line a scope uses, with the methods written out. A
    // single address is the other form of the list, as for `allow` and `deny`.
    let address = json!({"type": "string", "pattern": format!(
        "^\\s*{}\\s+https://[a-z0-9.-]+(?:{})?\\s*$",
        methods_pattern(),
        PATH.trim_start_matches('^').trim_end_matches('$')
    )});
    p["call"] = json!({"type": "array", "minItems": 1, "maxItems": MAX_ADDRESSES, "items": address});
    p["as"] = json!({"type": "string", "pattern": "^[A-Z0-9_]{1,48}$"});
    p["credential"] = json!({"type": "string", "pattern": CREDENTIAL});
    p["query"] = json!({"type": "array", "minItems": 1, "items": {"type": "string", "pattern": QUERY_NAME}});
    p["send"] = json!({"type": "object", "minProperties": 1, "maxProperties": 8,
        "additionalProperties": {"type": ["string", "number"]}});
    rule["oneOf"] = json!([
        {"required": ["allow"]}, {"required": ["deny"]}, {"required": ["action"]},
        {"required": ["call", "as"], "propertyNames": {"enum": CALL_KEYS}}
    ]);
    rule["dependentRequired"] = json!({
        "as": ["call"], "credential": ["call"], "query": ["call"], "send": ["call"], "call": ["as"]
    });
    rule["if"] = json!({"anyOf": [{"required": ["allow"]}, {"required": ["deny"]}]});
    rule["then"] = json!({"propertyNames": {"not": {"enum": TARGET_KEYS}}});
    Ok(())
}

fn port_or_range() -> Value {
    json!({"anyOf": [
        {"type": "integer", "minimum": 1, "maximum": u16::MAX},
        {"type": "string", "pattern": "^(?:\\$[a-zA-Z0-9._-]+|[0-9]{1,5}(?:-[0-9]{1,5})?(?:\\s*,\\s*[0-9]{1,5}(?:-[0-9]{1,5})?)*)$"}
    ]})
}

fn sets() -> Value {
    let names = json!({"type": "array", "minItems": 1, "maxItems": policy::MAX_ITEMS, "items": {"type": "string"}});
    json!({
        "type": "object", "minProperties": 1, "maxProperties": 64,
        "propertyNames": {"pattern": "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"},
        "additionalProperties": {"oneOf": [
            {"type": "object", "additionalProperties": false, "minProperties": 1, "maxProperties": 1,
             "properties": {"domains": names, "destinations": names,
                "ports": {"type": "array", "minItems": 1, "maxItems": policy::MAX_ITEMS, "items": port_or_range()}}},
            {"type": "object", "additionalProperties": false, "required": ["feed"],
             "oneOf": [{"required": ["domains"]}, {"required": ["destinations"]}],
             "properties": {
                "feed": {"enum": ["github-meta", "azure-service-tags", "microsoft-365", "threat-intel"]},
                "domains": {"const": true}, "destinations": {"const": true},
                "sha256": {"type": "string", "pattern": "^[a-fA-F0-9]{64}$"},
                "group": {"type": "string"}, "tag": {"type": "string"},
                "service": {"type": "string"}, "snapshot": {"type": "string"}
             }}
        ]}
    })
}

fn network() -> Result<Value> {
    let mut block = schema_for::<policy::Spec>()?;
    let options = schema_for::<policy::HybridOptions>()?;
    let p = &mut block["properties"];
    for (key, value) in options["properties"].as_object().expect("rules options") {
        p[key] = value.clone();
    }
    let modes = p["mode"]["enum"].as_array_mut().expect("network modes");
    modes.extend([json!("rules"), json!("advanced")]);
    p["sets"] = sets();
    p["logging"]["required"] = json!([]);
    p["tests"]["items"]["required"] = json!(["request", "expect"]);
    p["tests"]["items"]["properties"]["method"]["type"] = json!(["string", "null"]);
    p["tests"]["maxItems"] = policy::MAX_RULES.into();
    p["quic"]["const"] = "block".into();
    p["services"]["minItems"] = 1.into();
    p["services"]["maxItems"] = 32.into();
    let service = &mut p["services"]["items"]["properties"];
    service["credential"]["pattern"] = CREDENTIAL.into();
    service["operations"]["minItems"] = 1.into();
    service["operations"]["maxItems"] = 64.into();
    service["operations"]["items"]["required"] = json!(["methods", "path"]);
    let operation = &mut service["operations"]["items"]["properties"];
    operation["methods"]["minItems"] = 1.into();
    operation["methods"]["items"]["enum"] = json!(METHODS);
    operation["path"]["pattern"] = PATH.into();
    p["rules"]["maxItems"] = policy::MAX_RULES.into();
    rule_schema(&mut p["rules"]["items"])?;
    annotate(&mut block, schema::NETWORK);
    let p = &mut block["properties"];
    p["domains"]["anyOf"][1]["minItems"] = 1.into();
    block["oneOf"] = json!([
        {"properties": {"mode": {"const": "none"}, "default": {"const": "deny"}},
         "propertyNames": {"enum": ["mode", "default"]}},
        {"properties": {"mode": {"enum": ["allowlist", "denylist"]}}, "required": ["domains"],
         "if": {"properties": {"mode": {"const": "allowlist"}}},
         "then": {"properties": {"default": {"const": "deny"}}},
         "else": {"properties": {"default": {"const": "allow"}}},
         "propertyNames": {"enum": ["mode", "default", "domains"]}},
        {"properties": {"mode": {"enum": ["rules", "hybrid", "advanced"]}, "default": {"const": "deny"}},
         "not": {"required": ["services"]},
         "anyOf": [{"required": ["domains"]}, {"required": ["rules"], "properties": {"rules": {"contains": {
            "anyOf": [{"required": ["allow"]}, {"required": ["call"]}, {"required": ["action"], "properties": {"action": {"const": "allow"}}}]
         }}}}],
         "if": {"required": ["rules"], "properties": {"rules": {"contains": {"required": ["call"]}}}},
         "then": {"propertyNames": {"enum": ["mode", "rules", "default"]},
                  "properties": {"rules": {"maxItems": 32, "items": {"required": ["call"]}}}}},
        {"properties": {"mode": {"const": "firewall"}, "dns": {"not": {"const": "policy"}}},
         "propertyNames": {"enum": ["mode", "rules", "dns", "default"]}},
        {"properties": {"mode": {"const": "brokered"}}, "propertyNames": {"enum": ["mode", "rules", "domains", "logging", "default"]}},
        {"properties": {"mode": {"const": "services"}}, "required": ["services"], "propertyNames": {"enum": ["mode", "services"]}}
    ]);
    block["if"] =
        json!({"required": ["transparent"], "properties": {"transparent": {"const": true}}});
    block["then"] = json!({"properties": {"dns": {"const": "policy"}}});
    Ok(block)
}

/// A scope: `[METHODS ]https://HOST/PATH`. The host is a lowercase name, or `*.` and one; the port is always 443.
fn scope() -> Value {
    json!({"type": "string", "pattern": format!(
        "^\\s*(?:{}\\s+)?https://(?:\\*\\.)?[a-z0-9.-]+{}\\s*$",
        methods_pattern(),
        PATH.trim_start_matches('^').trim_end_matches('$')
    )})
}

/// A header the broker will send: letters, digits and `-`, and none of those that frame or route a request. The
/// patterns avoid look-ahead, which not every JSON Schema validator has.
fn header_name() -> Value {
    let barred = FORBIDDEN_HEADERS.map(any_case).join("|");
    let families: Vec<_> = FORBIDDEN_PREFIXES.iter().map(|p| format!("{}.*", any_case(p))).collect();
    json!({
        "type": "string", "pattern": "^[A-Za-z0-9-]{1,64}$",
        "not": {"type": "string", "pattern": format!("^(?:{barred}|{})$", families.join("|"))}
    })
}

/// How a secret is sent: `bearer`, `provider`, `{basic: USER}` or `{header: NAME, prefix: TEXT}`.
fn auth_forms() -> Value {
    json!([
        {"enum": ["bearer", "provider"]},
        {"type": "object", "additionalProperties": false, "required": ["basic"],
         "properties": {"basic": {"type": "string", "pattern": "^[ -9;-~]{1,256}$"}}},
        {"type": "object", "additionalProperties": false, "required": ["header"],
         "properties": {"header": {"$ref": "#/$defs/header"},
                        "prefix": {"type": "string", "maxLength": 64, "pattern": "^[ -~]*$"}}}
    ])
}

/// Settings of a provider: plain words, so nothing is taken for an option or a separator.
fn settings(object: &mut Value) {
    object["propertyNames"] = json!({"pattern": "^[A-Za-z0-9_]{1,32}$"});
    object["additionalProperties"] = json!({"type": "string", "pattern": "^[A-Za-z0-9._:/@-]{1,256}$"});
}

/// A program and its arguments, none empty.
fn program(command: &mut Value, at_least: u64) {
    command["maxItems"] = 64.into();
    command["items"]["minLength"] = 1.into();
    if at_least > 0 {
        command["minItems"] = at_least.into();
    }
}

/// What a credential and a provider both say about where a secret goes and how it is put on the request. The scope
/// and the header name are written once, in the `$defs` of the document (see `definitions`).
fn presentation(p: &mut Value) {
    p["scopes"]["maxItems"] = MAX_SCOPES.into();
    p["scopes"]["items"] = json!({"$ref": "#/$defs/scope"});
    p["ttl"]["pattern"] = DURATION.into();
    p["auth"]["oneOf"] = auth_forms();
    p["allowHeaders"]["items"] = json!({"$ref": "#/$defs/header"});
}

fn definitions() -> Value {
    json!({"scope": scope(), "header": header_name()})
}

/// `allowHeaders` only makes sense when the provider chooses the headers.
fn headers_need_a_provider() -> Value {
    json!({"if": {"required": ["allowHeaders"], "properties": {"allowHeaders": {"minItems": 1}}},
           "then": {"required": ["auth"], "properties": {"auth": {"const": "provider"}}}})
}

/// A grant names a command to run; an empty list is the same as none.
fn has_command() -> Value {
    json!({"required": ["command"], "properties": {"command": {"minItems": 1}}})
}

/// One credential of `credentials.yaml`.
fn grant(grant: &mut Value) {
    let p = &mut grant["properties"];
    p["env"]["pattern"] = ENV.into();
    settings(&mut p["with"]);
    program(&mut p["command"], 0);
    p["expires"]["pattern"] = DATE.into();
    grant["not"] = json!({"anyOf": [
        {"required": ["env", "provider"]},
        {"required": ["env"], "allOf": [has_command()]},
        {"required": ["provider"], "allOf": [has_command()]}
    ]});
    grant["dependentRequired"] = json!({"with": ["provider"], "format": ["command"]});
    grant["allOf"] = json!([
        // Only a program says how long its secret lasts; the store and the environment are read on every request.
        {"if": {"required": ["ttl"]},
         "then": {"anyOf": [{"required": ["provider"]}, has_command()]}},
        {"if": {"required": ["expires"]},
         "then": {"not": {"anyOf": [{"required": ["env"]}, {"required": ["provider"]}, has_command()]}}},
        headers_need_a_provider()
    ]);
}

/// `credentials.yaml`.
fn credentials() -> Result<Value> {
    let mut doc = schema_for::<Grants>()?;
    annotate(&mut doc, credential::FILE);
    doc["$defs"] = definitions();
    let p = &mut doc["properties"];
    p["version"]["const"] = 1.into();
    p["credentials"]["maxProperties"] = MAX_CREDENTIALS.into();
    p["credentials"]["propertyNames"] = json!({"pattern": CREDENTIAL});
    let one = &mut p["credentials"]["additionalProperties"];
    presentation(&mut one["properties"]);
    grant(one);
    Ok(doc)
}

/// A file of the `providers` folder.
fn provider() -> Result<Value> {
    let mut doc = schema_for::<Provider>()?;
    annotate(&mut doc, credential::PROVIDER);
    doc["$defs"] = definitions();
    let p = &mut doc["properties"];
    presentation(p);
    p["version"]["const"] = 1.into();
    p["name"]["pattern"] = CREDENTIAL.into();
    program(&mut p["command"], 1);
    program(&mut p["check"], 0);
    settings(&mut p["parameters"]);
    p["maxTtl"]["pattern"] = DURATION.into();
    doc["allOf"] = json!([headers_need_a_provider()]);
    Ok(doc)
}

fn document(kind: schema::Kind) -> Result<Value> {
    let mut doc = match kind {
        schema::Kind::Sandbox => schema_for::<Project>()?,
        schema::Kind::Profile => schema_for::<Recipe>()?,
    };
    annotate(&mut doc, schema::fields(kind));
    let p = &mut doc["properties"];
    p["version"]["const"] = 1.into();
    p["name"]["pattern"] = NAME.into();
    let resources = &mut p["resources"]["properties"];
    resources["cpus"]["minimum"] = 1.into();
    resources["cpus"]["maximum"] = 64.into();
    for (field, max) in [("memory", 262144), ("disk", 1048576)] {
        resources[field]["anyOf"] = json!([
            {"type": "integer", "minimum": 512, "maximum": max},
            {"type": "string", "pattern": "^[+]?0*[1-9][0-9]*(?:MiB|GiB)$"}
        ]);
    }
    let runtime = p["runtime"]["properties"]
        .as_object_mut()
        .expect("runtime fields");
    runtime["command"]["minItems"] = 1.into();
    runtime["workdir"]["pattern"] = "^/".into();
    runtime["agent"]["minLength"] = 1.into();
    runtime["agent"]["maxLength"] = 64.into();
    runtime["liveMountPaths"]["minItems"] = 1.into();
    runtime["liveMountPaths"]["maxItems"] = cdsbx_spec::paths::MAX_PATHS.into();
    runtime["liveMountPaths"]["items"]["pattern"] = FOLDER.into();
    match kind {
        schema::Kind::Profile => {
            p["extends"]["pattern"] = NAME.into();
            p["mcpServers"]["maxProperties"] = crate::MAX_MCP_SERVERS.into();
            p["mcpServers"]["propertyNames"] = json!({"pattern": "^[a-z0-9-]{1,24}$"});
            let server = &mut p["mcpServers"]["additionalProperties"];
            server["required"] = json!(["command"]);
            server["properties"]["command"]["pattern"] = "\\S".into();
            server["properties"]["cwd"]["pattern"] = "^/".into();
            server["properties"]["args"]["maxItems"] = 64.into();
            p["build"]["properties"]["commands"]["items"]["minItems"] = 1.into();
        }
        schema::Kind::Sandbox => {
            // A plan explicitly shows absent commands and disabled timers as null.
            runtime["command"]["type"] = json!(["array", "null"]);
            for key in ["liveMounts", "liveMountPaths", "toolsInside", "disposableJobs"] {
                runtime.remove(key);
            }
            p["profile"]["pattern"] = NAME.into();
            p["workspace"]["properties"]["target"]["const"] = "/workspace".into();
            p["mounts"]["items"]["properties"]["target"]["pattern"] = "^/(workspace$|mnt/.)".into();
            p["publish"]["maxItems"] = 32.into();
            for port in ["host", "guest"] {
                p["publish"]["items"]["properties"][port]["minimum"] = 1.into();
            }
            p["publishAuth"]["propertyNames"] = json!({"pattern": PORT});
            p["publishAuth"]["additionalProperties"]["pattern"] = NAME.into();
            p["lifecycle"]["deprecated"] = true.into();
            p["lifecycle"]["properties"]["stopAfter"]["pattern"] = DURATION.into();
            for key in ["pause", "stop"] {
                p["idle"]["properties"][key]["type"] = json!(["string", "null"]);
                p["idle"]["properties"][key]["pattern"] = DURATION.into();
            }
            let old = &mut p["lifecycle"]["properties"]["idle"];
            for key in ["pause", "stop", "after"] {
                old["properties"][key]["pattern"] = DURATION.into();
            }
            old["dependentRequired"] = json!({"after": ["action"], "action": ["after"]});
            old["if"] = json!({"required": ["after"]});
            old["then"] = json!({"propertyNames": {"enum": ["after", "action"]}});
            doc["not"] = json!({"required": ["idle", "lifecycle"]});
        }
    }
    Ok(doc)
}

/// Generate a schema from the same input types that `plan` and `validate` deserialize.
pub fn json_schema(kind: FileKind) -> Result<Value> {
    let mut root = match kind {
        FileKind::Sandbox => document(schema::Kind::Sandbox)?,
        FileKind::Profile => document(schema::Kind::Profile)?,
        FileKind::Network => json!({"oneOf": [
            {"$ref": "#/$defs/network"},
            {"type": "object", "additionalProperties": false, "required": ["network"],
             "properties": {"version": {"const": 1}, "network": {"$ref": "#/$defs/network"}}}
        ]}),
        FileKind::Credentials => credentials()?,
        FileKind::CredentialProvider => provider()?,
    };
    root["$schema"] = "https://json-schema.org/draft/2020-12/schema".into();
    root["$id"] = schema::schema_url(kind.schema_name()).into();
    root["title"] = format!("cdsbx {}", kind.name()).into();
    if !matches!(kind, FileKind::Credentials | FileKind::CredentialProvider) {
        root["$defs"] = json!({"network": network()?});
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_fields_match_the_serde_structs() -> Result<()> {
        fn compare(object: &Value, fields: &[Field]) {
            let properties = object["properties"].as_object().unwrap();
            assert_eq!(properties.len(), fields.len(), "{properties:?}");
            for f in fields {
                let child = &properties[f.name];
                match f.node {
                    Node::Map(inner) => compare(child, inner),
                    Node::List(&Node::Map(inner)) => compare(&child["items"], inner),
                    Node::Dict(&Node::Map(inner)) => compare(&child["additionalProperties"], inner),
                    _ => {}
                }
            }
        }
        compare(&schema_for::<Project>()?, schema::SANDBOX);
        compare(&schema_for::<Recipe>()?, schema::PROFILE);
        compare(&schema_for::<Grants>()?, credential::FILE);
        compare(&schema_for::<Provider>()?, credential::PROVIDER);
        Ok(())
    }

    #[test]
    fn published_schemas_match_the_input_types() -> Result<()> {
        for (kind, published) in [
            (
                FileKind::Sandbox,
                schema::json_schema(schema::Kind::Sandbox),
            ),
            (
                FileKind::Profile,
                schema::json_schema(schema::Kind::Profile),
            ),
            (FileKind::Network, schema::json_network_schema()),
            (FileKind::Credentials, schema::json_credentials_schema()),
            (FileKind::CredentialProvider, schema::json_provider_schema()),
        ] {
            let generated = json_schema(kind)?;
            assert!(
                generated == published,
                "Refresh docs/schemas with `cdsbx schema {}`",
                kind.schema_name()
            );
            assert_eq!(generated["$id"], schema::schema_url(kind.schema_name()));
        }
        Ok(())
    }

    #[test]
    fn documents_have_distinct_constraints_and_share_the_inner_policy() -> Result<()> {
        let sandbox = json_schema(FileKind::Sandbox)?;
        let profile = json_schema(FileKind::Profile)?;
        let policy = json_schema(FileKind::Network)?;
        let block = &policy["$defs"]["network"];
        assert_eq!(policy["oneOf"][0]["$ref"], "#/$defs/network");
        let wrapper = &policy["oneOf"][1];
        assert_eq!(wrapper["required"], json!(["network"]));
        assert_eq!(wrapper["properties"]["version"]["const"], 1);
        assert_eq!(wrapper["properties"]["network"]["$ref"], "#/$defs/network");
        assert_eq!(wrapper["additionalProperties"], false);
        for doc in [&sandbox, &profile] {
            assert_eq!(doc["$defs"]["network"], *block);
            assert_eq!(doc["properties"]["version"]["const"], 1);
            assert_eq!(
                doc["properties"]["resources"]["properties"]["cpus"]["maximum"],
                64
            );
        }
        let p = &sandbox["properties"];
        assert_eq!(
            p["publish"]["items"]["properties"]["guest"]["maximum"],
            65535
        );
        assert!(p["runtime"]["properties"].get("liveMounts").is_none());
        assert!(p["runtime"]["properties"].get("liveMountPaths").is_none());
        let p = &profile["properties"];
        assert_eq!(
            p["mcpServers"]["additionalProperties"]["required"],
            json!(["command"])
        );
        assert_eq!(
            p["build"]["properties"]["commands"]["items"]["items"]["type"],
            "string"
        );
        assert_eq!(
            p["build"]["properties"]["network"]["$ref"],
            "#/$defs/network"
        );
        assert_eq!(
            p["runtime"]["properties"]["liveMounts"]["enum"],
            json!(["deny", "read-only", "read-write"])
        );
        let folders = &p["runtime"]["properties"]["liveMountPaths"];
        assert_eq!(
            (folders["minItems"].as_u64(), folders["maxItems"].as_u64()),
            (Some(1), Some(32))
        );
        let rule = &block["properties"]["rules"]["items"]["properties"];
        assert_eq!(rule["allow"]["anyOf"][0]["type"], "string");
        assert_eq!(rule["allow"]["anyOf"][1]["type"], "array");
        assert_eq!(
            rule["git"]["properties"]["operations"]["items"]["enum"],
            json!(["fetch", "push"])
        );
        assert_eq!(
            rule["limits"]["properties"]["requestsPerMinute"]["minimum"],
            1
        );
        Ok(())
    }
}
