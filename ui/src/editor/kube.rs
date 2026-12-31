//! Kubernetes manifests: what the OpenAPI schema says about each kind, and what only the manifest shows, such as a selector
//! that none of the labels of its template match.
//!
//! A text holds one document, or several that start with `---`. Each is checked on its own lines, by its own `kind`.
use super::complete::{self, Source};
use super::docs;
use super::json::{self, Issue, Model, Rules, Shaper, Target};
use super::lex::{indent, split_comment, split_key, unquote};
use super::locate::Seg;
use super::schema::{Completion, Finding, Level, Schema};
use super::shape::{Field, Node};
use serde_json::Value;
use serde_yaml::{Mapping, Value as Yaml};
use std::sync::LazyLock;

/// What the schema says about one kind of object.
struct Kind {
    name: &'static str,
    api_version: &'static str,
    namespaced: bool,
    schema: &'static Value,
    /// The keys at the top of an object of the kind.
    fields: &'static [Field],
}

struct Library {
    model: &'static Model,
    kinds: Vec<Kind>,
    /// What every object has, for the kinds that the schema does not know, such as those of a custom resource.
    generic: &'static Value,
    generic_fields: &'static [Field],
}

/// The Kubernetes OpenAPI document, as `scripts/yaml-schemas.py` cuts it down.
static LIBRARY: LazyLock<Library> = LazyLock::new(Library::load);

fn fields_of(shaper: &mut Shaper, schema: &'static Value) -> &'static [Field] {
    match shaper.node(schema) {
        Node::Map(fields) => fields,
        _ => &[],
    }
}

impl Library {
    fn load() -> Self {
        let model: &'static Model = Box::leak(Box::new(Model::parse(include_str!("schemas/kube.json"))));
        let mut shaper = Shaper::new(model);
        let listed: &'static [Value] = model.root.get("kinds").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        let mut kinds = Vec::new();
        for entry in listed {
            let text = |name: &str| entry.get(name).and_then(Value::as_str).unwrap_or_default();
            let Some(schema) = model.def(text("def")) else { continue };
            kinds.push(Kind {
                name: text("kind"),
                api_version: text("apiVersion"),
                namespaced: entry.get("namespaced").and_then(Value::as_bool).unwrap_or(true),
                schema,
                fields: fields_of(&mut shaper, schema),
            });
        }
        let generic: &'static Value = Box::leak(Box::new(serde_json::json!({
            "type": "object",
            "properties": {
                "apiVersion": {"type": "string", "description": "The group and the version of the API that defines the kind, such as `apps/v1`."},
                "kind": {"type": "string", "description": "What the object is, such as `Deployment`."},
                "metadata": {"$ref": "#/$defs/meta.v1.ObjectMeta"}
            },
            "additionalProperties": true
        })));
        let generic_fields = fields_of(&mut shaper, generic);
        Self { model, kinds, generic, generic_fields }
    }

    fn kind(&self, name: &str) -> Option<&Kind> {
        self.kinds.iter().find(|kind| kind.name == name)
    }
}

pub struct KubeSchema;

/// The schema of Kubernetes manifests.
pub static KUBERNETES: KubeSchema = KubeSchema;

impl Schema for KubeSchema {
    fn documents(&self) -> bool {
        true
    }

    fn validate(&self, text: &str) -> Vec<Finding> {
        let mut found = Vec::new();
        for doc in docs::split(text) {
            if doc.is_blank() {
                continue;
            }
            let Ok(value) = serde_yaml::from_str::<Yaml>(doc.text) else { continue };
            let mut issues = Vec::new();
            manifest(&value, &mut Vec::new(), &mut issues);
            found.extend(json::findings(doc.text, doc.line, issues));
        }
        found
    }

    fn complete(&self, text: &str, caret: usize, explicit: bool) -> Option<Completion> {
        let doc = docs::at(text, caret)?;
        let source = KubeSource { kind: kind_of(doc.text) };
        let mut found = complete::complete(&source, doc.text, caret - doc.start, explicit)?;
        found.from += doc.start;
        found.to += doc.start;
        Some(found)
    }
}

/// The path of a key below `at`.
fn child(at: &[Seg], keys: &[&str]) -> Vec<Seg> {
    at.iter().cloned().chain(keys.iter().map(|name| Seg::Key((*name).to_owned()))).collect()
}

fn found(value: &Yaml) -> &'static str {
    match value {
        Yaml::Null => "nothing",
        Yaml::Bool(_) => "a boolean",
        Yaml::Number(_) => "a number",
        Yaml::String(_) => "text",
        Yaml::Sequence(_) => "a list",
        Yaml::Mapping(_) => "a mapping",
        Yaml::Tagged(_) => "a tagged value",
    }
}

/// Checks one object, and the objects of a `List`; `at` is where it is in its document.
fn manifest(value: &Yaml, at: &mut Vec<Seg>, issues: &mut Vec<Issue>) {
    let Some(map) = value.as_mapping() else {
        let message = format!("a manifest is a mapping with `apiVersion`, `kind` and `metadata`, found {}", found(value));
        issues.push(Issue::new(at, Target::Value, Level::Error, message));
        return;
    };
    if !map.contains_key("apiVersion") {
        let issue = Issue::new(at, Target::Key, Level::Error, "missing `apiVersion`")
            .hint("name the API that the kind belongs to, such as `apiVersion: apps/v1`");
        issues.push(issue);
    }
    if !map.contains_key("kind") {
        let issue = Issue::new(at, Target::Key, Level::Error, "missing `kind`").hint("say what the object is, such as `kind: Deployment`");
        issues.push(issue);
        return;
    }
    let kind = map.get("kind").and_then(Yaml::as_str).unwrap_or_default();

    if kind == "List" {
        if let Some(Yaml::Sequence(items)) = map.get("items") {
            for (i, item) in items.iter().enumerate() {
                let depth = at.len();
                at.push(Seg::Key("items".to_owned()));
                at.push(Seg::Idx(i));
                manifest(item, at, issues);
                at.truncate(depth);
            }
        }
        return;
    }

    let library = &*LIBRARY;
    let known = library.kind(kind);
    // What the live object of a cluster has: a `null` stands for no value.
    let rules = Rules { interpolation: false, unknown: Some(Level::Warning), null_ok: true };
    let mut checked = json::check(library.model, known.map_or(library.generic, |k| k.schema), value, rules);
    for issue in &mut checked {
        issue.path.splice(0..0, at.iter().cloned());
    }
    issues.extend(checked);
    identity(kind, map, at, issues);
    if let Some(known) = known {
        details(known, map, at, issues);
    }
}

/// An object is told from the others by its name.
fn identity(kind: &str, map: &Mapping, at: &[Seg], issues: &mut Vec<Issue>) {
    let Some(metadata) = map.get("metadata") else {
        let issue = Issue::new(at, Target::Key, Level::Error, "missing `metadata`")
            .hint("an object has a name: `metadata:` with `name: my-app` below it");
        issues.push(issue);
        return;
    };
    // A value of the wrong kind is for the schema to report.
    let Some(metadata) = metadata.as_mapping() else { return };
    match metadata.get("name") {
        None if !metadata.contains_key("generateName") => {
            let issue = Issue::new(&child(at, &["metadata"]), Target::Key, Level::Error, "missing `name`")
                .hint("every object has a `name`, or a `generateName` that the server completes");
            issues.push(issue);
        }
        Some(Yaml::String(name)) => {
            if let Some(hint) = name_problem(kind, name) {
                let message = format!("`{name}` is not a valid name");
                issues.push(Issue::new(&child(at, &["metadata", "name"]), Target::Value, Level::Error, message).hint(hint));
            }
        }
        _ => {}
    }
}

/// A part of a DNS name: lowercase letters, digits and `-`, not starting or ending with a `-`.
fn is_label(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !text.starts_with('-') && !text.ends_with('-')
}

/// What is wrong with a name, by the rules of the kind: most objects are named like a DNS subdomain, a namespace like a
/// label, and a service like a label that starts with a letter.
fn name_problem(kind: &str, name: &str) -> Option<&'static str> {
    // Roles are named by paths, and a name may hold a template.
    if matches!(kind, "Role" | "ClusterRole" | "RoleBinding" | "ClusterRoleBinding") || name.contains(['$', '{']) {
        return None;
    }
    let (fine, hint) = match kind {
        "Namespace" => (
            name.len() <= 63 && is_label(name),
            "use lowercase letters, digits and `-`, up to 63 characters, starting and ending with a letter or digit",
        ),
        "Service" => (
            name.len() <= 63 && is_label(name) && name.starts_with(|c: char| c.is_ascii_lowercase()),
            "a service name is up to 63 lowercase letters, digits or `-`, and starts with a letter",
        ),
        _ => (
            name.len() <= 253 && name.split('.').all(is_label),
            "use lowercase letters, digits, `-` and `.`, up to 253 characters, starting and ending with a letter or digit",
        ),
    };
    (!fine).then_some(hint)
}

/// What the kind makes of an object that the schema alone does not say.
fn details(kind: &Kind, map: &Mapping, at: &[Seg], issues: &mut Vec<Issue>) {
    if let Some(version) = map.get("apiVersion").and_then(Yaml::as_str) {
        if version != kind.api_version {
            let message = format!("expected `{}` for a {}, found `{version}`", kind.api_version, kind.name);
            let issue = Issue::new(&child(at, &["apiVersion"]), Target::Value, Level::Warning, message)
                .hint(format!("the fields are checked as `{}`", kind.api_version));
            issues.push(issue);
        }
    }
    match kind.name {
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" => selector(map, at, issues),
        "Secret" => base64_values(map, "data", "put plain text under `stringData` instead", at, issues),
        "ConfigMap" => base64_values(map, "binaryData", "plain text goes under `data`", at, issues),
        _ => {}
    }
}

fn dig<'a>(map: &'a Mapping, keys: &[&str]) -> Option<&'a Mapping> {
    let mut node = map;
    for name in keys {
        node = node.get(*name)?.as_mapping()?;
    }
    Some(node)
}

fn scalar_text(value: &Yaml) -> Option<String> {
    match value {
        Yaml::String(text) => Some(text.clone()),
        Yaml::Number(n) => Some(n.to_string()),
        Yaml::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// A controller owns the pods that its selector matches, and it creates pods from its template: a selector that the
/// labels of the template do not satisfy is refused by the API server.
fn selector(map: &Mapping, at: &[Seg], issues: &mut Vec<Issue>) {
    let Some(wanted) = dig(map, &["spec", "selector", "matchLabels"]) else { return };
    let labels = dig(map, &["spec", "template", "metadata", "labels"]);
    for (name, value) in wanted {
        let (Some(name), Some(want)) = (name.as_str(), scalar_text(value)) else { continue };
        let has = labels.and_then(|labels| labels.get(name)).and_then(scalar_text);
        if has.as_deref() != Some(want.as_str()) {
            let message = format!("the pod template has no label `{name}: {want}`");
            let issue = Issue::new(&child(at, &["spec", "selector", "matchLabels", name]), Target::Key, Level::Error, message)
                .hint("the labels in `spec.template.metadata.labels` have to include every label of the selector");
            issues.push(issue);
        }
    }
}

/// Whether a text is base64, as the API server reads the bytes of a secret.
fn is_base64(text: &str) -> bool {
    let body: Vec<char> = text.chars().filter(|c| !matches!(c, '\r' | '\n')).collect();
    let payload = body.iter().take_while(|c| **c != '=').count();
    let padding = body.len() - payload;
    body.len() % 4 == 0
        && padding <= 2
        && body[..payload].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'))
        && body[payload..].iter().all(|c| *c == '=')
}

fn base64_values(map: &Mapping, field: &str, hint: &str, at: &[Seg], issues: &mut Vec<Issue>) {
    let Some(data) = map.get(field).and_then(Yaml::as_mapping) else { return };
    for (name, value) in data {
        let (Some(name), Some(text)) = (name.as_str(), value.as_str()) else { continue };
        if !is_base64(text) && !text.contains(['$', '{']) {
            let message = format!("`{field}` holds base64, and this is not");
            issues.push(Issue::new(&child(at, &[field, name]), Target::Value, Level::Error, message).hint(hint));
        }
    }
}

/// The kind that a document says it is, read from its top level.
fn kind_of(text: &str) -> Option<&'static Kind> {
    let name = text.lines().find_map(|raw| {
        let code = split_comment(raw).0.trim_end();
        if indent(code) != 0 {
            return None;
        }
        let (name, tail) = split_key(code)?;
        (unquote(name) == "kind").then(|| unquote(tail.trim()))
    })?;
    LIBRARY.kind(&name)
}

struct KubeSource {
    kind: Option<&'static Kind>,
}

impl Source for KubeSource {
    fn root(&self) -> &'static [Field] {
        self.kind.map_or(LIBRARY.generic_fields, |kind| kind.fields)
    }

    /// The server writes the status.
    fn hidden(&self, name: &str) -> bool {
        name == "status"
    }

    fn values(&self, path: &str) -> Option<Vec<(String, String)>> {
        let library = &*LIBRARY;
        match path {
            "kind" => Some(
                library
                    .kinds
                    .iter()
                    .map(|kind| {
                        let scope = if kind.namespaced { "namespaced" } else { "cluster-wide" };
                        (kind.name.to_owned(), format!("{} · {scope}", kind.api_version))
                    })
                    .collect(),
            ),
            "apiVersion" => {
                // The version of the kind that is written, or else every version that a kind has, with the kinds.
                let mut versions: Vec<(&str, Vec<&str>)> = Vec::new();
                for kind in library.kinds.iter().filter(|kind| self.kind.is_none_or(|own| std::ptr::eq(own, *kind))) {
                    match versions.iter_mut().find(|(version, _)| *version == kind.api_version) {
                        Some((_, names)) => names.push(kind.name),
                        None => versions.push((kind.api_version, vec![kind.name])),
                    }
                }
                Some(versions.into_iter().map(|(version, names)| (version.to_owned(), names.join(", "))).collect())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  labels:
    app: web
spec:
  replicas: 2
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.27
          ports:
            - containerPort: 80
          resources:
            limits:
              memory: 128Mi
              cpu: 500m
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  selector:
    app: web
  ports:
    - port: 80
      targetPort: 80
---
# nothing here
";

    /// What `kubectl get deployment web -o yaml` writes, and what the editor shows to edit.
    const LIVE: &str = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  annotations:
    deployment.kubernetes.io/revision: \"1\"
  creationTimestamp: \"2025-01-01T10:00:00Z\"
  generation: 1
  labels:
    app: web
  managedFields:
  - apiVersion: apps/v1
    fieldsType: FieldsV1
    fieldsV1:
      f:metadata:
        f:labels:
          .: {}
    manager: kubectl
    operation: Update
    time: \"2025-01-01T10:00:00Z\"
  name: web
  namespace: default
  resourceVersion: \"123\"
  uid: 5b0a43f4-0000-4000-8000-000000000000
spec:
  progressDeadlineSeconds: 600
  replicas: 1
  revisionHistoryLimit: 10
  selector:
    matchLabels:
      app: web
  strategy:
    rollingUpdate:
      maxSurge: 25%
      maxUnavailable: 25%
    type: RollingUpdate
  template:
    metadata:
      creationTimestamp: null
      labels:
        app: web
    spec:
      containers:
      - image: nginx:1.27
        imagePullPolicy: IfNotPresent
        name: web
        resources: {}
        terminationMessagePath: /dev/termination-log
        terminationMessagePolicy: File
      dnsPolicy: ClusterFirst
      restartPolicy: Always
      schedulerName: default-scheduler
      securityContext: {}
      terminationGracePeriodSeconds: 30
status:
  availableReplicas: 1
  conditions:
  - lastTransitionTime: \"2025-01-01T10:00:05Z\"
    lastUpdateTime: \"2025-01-01T10:00:05Z\"
    message: Deployment has minimum availability.
    reason: MinimumReplicasAvailable
    status: \"True\"
    type: Available
  observedGeneration: 1
  readyReplicas: 1
  replicas: 1
  updatedReplicas: 1
";

    const BROKEN: &str = "\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: My_App
spec:
  replicas: two
  selector:
    matchLabels:
      app: web
  template:
    metadata:
      labels:
        app: shop
    spec:
      containers:
        - name: web
          imagee: nginx
---
apiVersion: v1
kind: Secret
metadata:
  name: token
data:
  password: not base64!
---
kind: Pod
spec:
  containers: []
";

    fn problems(text: &str) -> Vec<(usize, Level, String)> {
        KUBERNETES.validate(text).into_iter().map(|f| (f.line.unwrap_or(0), f.level, f.message)).collect()
    }

    fn has(found: &[(usize, Level, String)], line: usize, text: &str) -> bool {
        found.iter().any(|(l, _, message)| *l == line && message.contains(text))
    }

    #[test]
    fn manifests_that_are_right_have_nothing_to_say() {
        assert_eq!(problems(APP), []);
        assert_eq!(problems(""), []);
        assert_eq!(problems("---\n---\n"), []);
    }

    #[test]
    fn a_live_object_is_not_picked_at() {
        // Read-only fields, an open status, `null` for what has no value, and lists written at the indent of their key.
        assert_eq!(problems(LIVE), []);
    }

    #[test]
    fn every_document_is_checked_by_its_own_kind_on_its_own_lines() {
        let found = problems(BROKEN);
        assert!(has(&found, 4, "`My_App` is not a valid name"), "{found:?}");
        assert!(has(&found, 6, "expected a whole number, found text"), "{found:?}");
        assert!(has(&found, 9, "the pod template has no label `app: web`"), "{found:?}");
        assert!(has(&found, 16, "missing `image`"), "{found:?}");
        assert!(has(&found, 17, "unknown field `imagee`"), "{found:?}");
        assert!(has(&found, 24, "`data` holds base64"), "{found:?}");
        // The third document has a kind and no apiVersion and no metadata.
        assert!(has(&found, 26, "missing `apiVersion`"), "{found:?}");
        assert!(has(&found, 26, "missing `metadata`"), "{found:?}");
        let level = |line: usize, text: &str| found.iter().find(|(l, _, m)| *l == line && m.contains(text)).map(|f| f.1);
        assert_eq!(level(17, "unknown field"), Some(Level::Warning));
        assert_eq!(level(4, "not a valid name"), Some(Level::Error));
    }

    #[test]
    fn a_workload_needs_its_spec_and_a_container_its_image() {
        let found = problems("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n");
        assert!(has(&found, 1, "missing `spec`"), "{found:?}");
        let found = problems("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: a\n");
        assert!(has(&found, 7, "missing `image`"), "{found:?}");
    }

    #[test]
    fn a_name_follows_the_rules_of_its_kind() {
        let name = |kind: &str, name: &str| {
            let api = if kind == "Namespace" || kind == "Service" || kind == "ConfigMap" { "v1" } else { "rbac.authorization.k8s.io/v1" };
            problems(&format!("apiVersion: {api}\nkind: {kind}\nmetadata:\n  name: {name}\n")).into_iter().any(|(_, _, m)| m.contains("is not a valid name"))
        };
        assert!(!name("ConfigMap", "my.config-1"));
        assert!(name("ConfigMap", "My.config"));
        assert!(name("Service", "1web"), "a service starts with a letter");
        assert!(!name("Service", "web-1"));
        assert!(name("Namespace", "a.b"), "a namespace is a label, without dots");
        assert!(!name("ClusterRole", "system:node"), "roles are named by paths");
    }

    #[test]
    fn the_objects_of_a_list_are_checked_where_they_are() {
        let list = "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: ConfigMap\n    metadata:\n      name: One\n    data:\n      a: b\n";
        let found = problems(list);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(has(&found, 7, "items[0].metadata.name: `One` is not a valid name"), "{found:?}");
    }

    #[test]
    fn a_kind_that_the_schema_does_not_know_is_checked_for_its_identity_only() {
        let widget = "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\nspec:\n  anything: [1, 2]\n";
        assert_eq!(problems(widget), []);
        let nameless = "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  labels: {a: b}\n";
        assert!(has(&problems(nameless), 3, "missing `name`"));
        assert!(has(&problems("- a\n- b\n"), 1, "a manifest is a mapping"));
    }

    #[test]
    fn the_version_of_a_kind_is_the_one_the_schema_knows() {
        let found = problems("apiVersion: apps/v1beta1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  selector: {matchLabels: {a: b}}\n  template: {metadata: {labels: {a: b}}, spec: {containers: [{name: c, image: i}]}}\n");
        let version = found.iter().find(|(line, _, _)| *line == 1).expect("the version");
        assert_eq!(version.1, Level::Warning);
        assert_eq!(version.2, "apiVersion: expected `apps/v1` for a Deployment, found `apps/v1beta1`");
    }

    #[test]
    fn what_is_not_base64_is_found_in_a_secret() {
        let secret = |value: &str| problems(&format!("apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\ndata:\n  k: {value}\n")).len();
        assert_eq!(secret("cGFzc3dvcmQ="), 0);
        assert_eq!(secret("\"\""), 0);
        assert_eq!(secret("password"), 0, "eight letters are valid base64");
        assert_eq!(secret("hunter2"), 1);
        assert_eq!(secret("a=b="), 1);
    }

    fn offered(marked: &str, explicit: bool) -> Vec<String> {
        let caret = marked.find('|').expect("a caret");
        let text = marked.replace('|', "");
        KUBERNETES.complete(&text, caret, explicit).map(|c| c.items.into_iter().map(|i| i.label).collect()).unwrap_or_default()
    }

    #[test]
    fn the_kinds_and_the_version_of_the_kind_are_offered() {
        let kinds = offered("apiVersion: apps/v1\nkind: |\n", false);
        assert!(kinds.contains(&"Deployment".to_owned()) && kinds.contains(&"Pod".to_owned()), "{kinds:?}");
        assert_eq!(kinds.len(), 28);
        assert_eq!(offered("apiVersion: |\nkind: Deployment\n", false), ["apps/v1"]);
        let versions = offered("apiVersion: |\n", false);
        assert!(versions.contains(&"v1".to_owned()) && versions.contains(&"apps/v1".to_owned()), "{versions:?}");
    }

    #[test]
    fn keys_are_those_of_the_kind_of_the_document_the_caret_is_in() {
        let spec = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\nspec:\n  rep|";
        assert_eq!(offered(spec, false), ["replicas"]);
        let second = "kind: Pod\n---\nkind: Service\nspec:\n  |";
        let keys = offered(second, true);
        assert!(keys.contains(&"ports".to_owned()) && keys.contains(&"selector".to_owned()), "{keys:?}");
        assert!(!keys.contains(&"containers".to_owned()), "{keys:?}");
        let top = offered("kind: Pod\n---\n|", true);
        assert_eq!(top, ["apiVersion", "kind", "metadata"]);
        // The status is the server's.
        assert!(!offered("kind: Pod\n|", true).contains(&"status".to_owned()));
        // Nothing is suggested on a marker line.
        assert!(offered("kind: Pod\n---|\n", true).is_empty());
    }
}
