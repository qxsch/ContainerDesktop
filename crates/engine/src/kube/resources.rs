use super::{Engine, CONTAINER, K3S_CONFIG};
use crate::exec::{Terminal, TerminalCommand};
use anyhow::{anyhow, bail, ensure, Result};
use cd_models::*;
use serde_json::Value;

const LAST_APPLIED: &str = "kubectl.kubernetes.io/last-applied-configuration";

pub(super) fn dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

pub(super) fn validate_target(namespace: &str, name: &str) -> Result<()> {
    ensure!(dns_label(namespace), "Enter a valid namespace.");
    ensure!(name.len() <= 253 && name.split('.').all(dns_label), "Enter a valid Kubernetes name.");
    Ok(())
}

fn discover(output: &str) -> Result<Vec<KubeResource>> {
    let mut kinds = Vec::new();
    for line in output.lines().filter(|l| !l.trim().is_empty()) {
        // SHORTNAMES may be empty. Read the columns around NAMESPACED instead.
        let fields: Vec<_> = line.split_whitespace().collect();
        let i = fields
            .iter()
            .position(|v| matches!(*v, "true" | "false"))
            .filter(|i| *i >= 2 && *i + 1 < fields.len())
            .ok_or_else(|| anyhow!("Unexpected kubectl api-resources output: {line}"))?;
        let api_version = fields[i - 1];
        let resource = match api_version.split_once('/') {
            Some((group, _)) => format!("{}.{group}", fields[0]),
            None => fields[0].to_string(),
        };
        if resource.split('.').all(dns_label) {
            kinds.push(KubeResource {
                resource,
                api_version: api_version.into(),
                kind: fields[i + 1].into(),
                namespaced: fields[i] == "true",
            });
        }
    }
    ensure!(!kinds.is_empty(), "No listable Kubernetes resources found.");
    kinds.sort_by(|a, b| a.resource.cmp(&b.resource));
    Ok(kinds)
}

fn validate_object(kind: &KubeResource, target: &KubeObject) -> Result<()> {
    ensure!(kind.resource == target.resource, "Unexpected resource type.");
    ensure!(
        if kind.namespaced { dns_label(&target.namespace) } else { target.namespace.is_empty() },
        "Select the correct namespace for this resource."
    );
    // RBAC names can include colons; leading flags, paths and resource lists are never names.
    let name = &target.name;
    ensure!(
        !name.is_empty()
            && !name.starts_with('-')
            && name.len() <= 512
            && !matches!(name.as_str(), "." | "..")
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.:@".contains(&c)),
        "Invalid object name."
    );
    Ok(())
}

fn editable(mut doc: Value) -> Result<Value> {
    ensure!(doc["kind"] != "Secret" && !doc["kind"].is_null(), "Secret contents are not available.");
    let meta = doc["metadata"].as_object_mut().ok_or_else(|| anyhow!("Missing metadata."))?;
    meta.remove("managedFields");
    if let Some(a) = meta.get_mut("annotations").and_then(Value::as_object_mut) {
        a.remove(LAST_APPLIED);
    }
    Ok(doc)
}

fn replacement(live: &Value, yaml: &str) -> Result<Value> {
    let mut next: Value = serde_yaml::from_str(yaml).map_err(|e| {
        let where_ = e.location().map(|l| format!(" at line {}, column {}", l.line(), l.column())).unwrap_or_default();
        anyhow!("Expected one valid YAML document{where_}.")
    })?;
    for path in ["/apiVersion", "/kind", "/metadata/name", "/metadata/namespace", "/metadata/uid", "/metadata/resourceVersion"] {
        ensure!(next.pointer(path) == live.pointer(path), "{path} changed. Reopen the resource before editing.");
    }
    ensure!(
        live["metadata"]["resourceVersion"].is_string() && live["metadata"]["uid"].is_string(),
        "This API does not support version-checked edits."
    );
    ensure!(live["kind"] != "Secret", "Secret contents are not available.");
    ensure!(live["status"] == next["status"], "Status is managed by Kubernetes.");
    ensure!(next["metadata"]["annotations"].get(LAST_APPLIED).is_none(), "The last-applied annotation is managed by kubectl.");
    if let Some(annotation) = live["metadata"]["annotations"].get(LAST_APPLIED) {
        ensure!(
            next["metadata"]["annotations"].is_null() || next["metadata"]["annotations"].is_object(),
            "Expected an annotations mapping."
        );
        next["metadata"]["annotations"][LAST_APPLIED] = annotation.clone();
    }
    Ok(next)
}

fn changed_fields(old: &Value, new: &Value, path: &str, fields: &mut Vec<String>) {
    if old == new {
        return;
    }
    if let (Some(a), Some(b)) = (old.as_object(), new.as_object()) {
        for key in a.keys().chain(b.keys().filter(|k| !a.contains_key(*k))) {
            let name = format!("{path}/{key}");
            match (a.get(key), b.get(key)) {
                (Some(l), Some(r)) => changed_fields(l, r, &name, fields),
                (None, Some(_)) => fields.push(format!("+ {name}")),
                _ => fields.push(format!("- {name}")),
            }
        }
    } else {
        fields.push(format!("~ {path}"));
    }
}

fn metrics(output: &str) -> Result<Vec<KubeUsage>> {
    let mut rows = Vec::new();
    for line in output.lines().filter(|s| !s.trim().is_empty()) {
        let cols: Vec<_> = line.split_whitespace().collect();
        let [ns, pod, cpu, mem] = cols.as_slice() else { bail!("Unexpected kubectl top output: {line}") };
        rows.push(KubeUsage { namespace: ns.to_string(), pod: pod.to_string(), cpu: cpu.to_string(), memory: mem.to_string() });
    }
    Ok(rows)
}

impl Engine {
    pub async fn kube_discover(&self) -> Result<Vec<KubeResource>> {
        discover(&self.kubectl(&["api-resources", "--verbs=list", "--no-headers"], None).await?)
    }

    async fn resource(&self, name: &str) -> Result<KubeResource> {
        self.kube_discover()
            .await?
            .into_iter()
            .find(|k| k.resource == name)
            .ok_or_else(|| anyhow!("Unknown resource. Refresh API discovery."))
    }

    pub async fn kube_browse(&self, resource: &str, namespace: &str) -> Result<Vec<KubeRow>> {
        let kind = self.resource(resource).await?;
        let mut args = vec![
            "get",
            resource,
            "-o",
            r#"jsonpath={range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.metadata.creationTimestamp}{"\n"}{end}"#,
        ];
        if kind.namespaced {
            if namespace.is_empty() {
                args.push("-A");
            } else {
                ensure!(dns_label(namespace), "Invalid namespace.");
                args.extend(["-n", namespace]);
            }
        }
        self.kubectl(&args, None)
            .await?
            .lines()
            .map(|line| {
                let [namespace, name, created]: [&str; 3] = line
                    .split('\t')
                    .collect::<Vec<_>>()
                    .try_into()
                    .map_err(|_| anyhow!("Invalid metadata returned by kubectl."))?;
                Ok(KubeRow {
                    target: KubeObject { resource: resource.into(), namespace: namespace.into(), name: name.into() },
                    created: created.into(),
                })
            })
            .collect()
    }

    async fn object(&self, target: &KubeObject) -> Result<Value> {
        let kind = self.resource(&target.resource).await?;
        validate_object(&kind, target)?;
        ensure!(kind.kind != "Secret" && kind.resource != "secrets", "Secrets are metadata only.");
        let json = self.kubectl(&["get", &target.resource, &target.name, "-n", &target.namespace, "-o", "json"], None).await?;
        let doc: Value = serde_json::from_str(&json)?;
        ensure!(
            doc["kind"] == kind.kind
                && doc["apiVersion"] == kind.api_version
                && doc["metadata"]["name"] == target.name
                && doc["metadata"]["namespace"].as_str().unwrap_or("") == target.namespace,
            "The resource did not match API discovery. Refresh the list."
        );
        Ok(doc)
    }

    pub async fn kube_inspect(&self, target: &KubeObject, view: KubeView) -> Result<String> {
        let doc = self.object(target).await?;
        match view {
            KubeView::Yaml => Ok(serde_yaml::to_string(&editable(doc)?)?),
            KubeView::Describe => {
                self.kubectl(&["describe", &target.resource, &target.name, "-n", &target.namespace, "--show-events=false"], None)
                    .await
            }
            KubeView::Events => {
                let uid = doc["metadata"]["uid"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| anyhow!("No resource UID available."))?;
                let selector = format!("involvedObject.uid={uid}");
                let text = self
                    .kubectl(
                        &["get", "events", "-A", "--field-selector", &selector, "--sort-by=.metadata.creationTimestamp"],
                        None,
                    )
                    .await?;
                Ok(if text.trim().is_empty() { "No events for this object.".into() } else { text })
            }
        }
    }

    pub async fn kube_manifest(&self, target: Option<&KubeObject>, yaml: &str, preview: bool) -> Result<String> {
        ensure!(!yaml.trim().is_empty() && yaml.len() <= 4 * 1024 * 1024, "Enter YAML up to 4 MiB.");
        let mut args = vec!["-f", "-", "--validate=strict"];
        if preview {
            args.push("--dry-run=server");
        }
        let mut before = None;
        let input = if let Some(target) = target {
            // A PUT with resourceVersion is atomic. Never force, delete/recreate or
            // merge a stale editor buffer into a newer object.
            let live = self.object(target).await?;
            let next = replacement(&live, yaml)?;
            args.insert(0, "replace");
            if !target.namespace.is_empty() {
                args.extend(["-n", &target.namespace]);
            }
            if preview {
                args.extend(["-o", "json"]);
                before = Some(editable(live)?);
            }
            serde_json::to_vec(&next)?
        } else {
            args.insert(0, "apply");
            yaml.as_bytes().to_vec()
        };
        let output = self.kubectl(&args, Some(input)).await.map_err(|e| {
            // A rejected patch can echo an entire manifest including credentials.
            let message = e.to_string();
            let reason =
                ["Conflict", "Forbidden", "Unauthorized", "NotFound", "Invalid", "BadRequest", "connection refused", "timed out"]
                    .into_iter()
                    .find(|reason| message.contains(reason))
                    .unwrap_or("check the manifest and cluster connection");
            anyhow!("kubectl {} failed: {reason}. Manifest error details withheld to protect values.", args[0])
        })?;
        if let Some(before) = before {
            let after = editable(serde_json::from_str(&output)?)?;
            let mut fields = Vec::new();
            changed_fields(&before, &after, "", &mut fields);
            return Ok(if fields.is_empty() {
                "Server dry run: no changes.".into()
            } else {
                format!("Server dry run: changed fields\n{}", fields.join("\n"))
            });
        }
        Ok(output)
    }

    pub async fn kube_metrics(&self) -> Result<Vec<KubeUsage>> {
        let output = self
            .kubectl(&["top", "pods", "-A", "--no-headers"], None)
            .await
            .map_err(|e| anyhow!("Pod usage requires the Kubernetes Metrics API (metrics-server): {e}"))?;
        metrics(&output)
    }

    pub async fn kube_terminal(
        &self,
        target: &PodShell,
        session: String,
        cols: u16,
        rows: u16,
        emit: impl Fn(ExecOutput) + Send + Sync + 'static,
    ) -> Result<Terminal> {
        validate_target(&target.namespace, &target.pod)?;
        ensure!(dns_label(&target.container), "Select a valid container.");
        let cmd = [
            "kubectl",
            "--kubeconfig",
            K3S_CONFIG,
            "exec",
            "-it",
            "-n",
            &target.namespace,
            &target.pod,
            "-c",
            &target.container,
            "--",
            "/bin/sh",
        ];
        let command = TerminalCommand { cmd: cmd.into_iter().map(str::to_owned).collect(), ..Default::default() };
        Terminal::start_with(self, CONTAINER, session, cols, rows, command, None, emit).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn discovery_handles_empty_short_names_and_crds() {
        let resources = discover("nodes no v1 false Node\nwidgets example.test/v1beta1 true Widget\n").unwrap();
        assert_eq!(resources[1].resource, "widgets.example.test");
        let mut target = KubeObject { resource: resources[1].resource.clone(), namespace: "demo".into(), name: "alpha".into() };
        assert!(validate_object(&resources[1], &target).is_ok());
        target.name = "--all".into();
        assert!(validate_object(&resources[1], &target).is_err());
        assert!(validate_target("kube-system", "--help").is_err());
        assert!(validate_target("../default", "test").is_err());
    }

    #[test]
    fn editing_protects_identity_revision_and_hidden_annotations() {
        let live = json!({"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"foo","namespace":"default",
            "uid":"123","resourceVersion":"17","annotations":{(LAST_APPLIED):"sensitive"}},"spec":{"replicas":1}});
        let mut next = editable(live.clone()).unwrap();
        assert!(!next.to_string().contains("sensitive"));
        next["spec"]["replicas"] = json!(2);
        let restored = replacement(&live, &next.to_string()).unwrap();
        assert_eq!(restored["metadata"]["annotations"][LAST_APPLIED], "sensitive");
        let mut fields = vec![];
        changed_fields(&live, &restored, "", &mut fields);
        assert_eq!(fields, ["~ /spec/replicas"]);
        for key in ["resourceVersion", "uid", "name", "namespace"] {
            let mut changed = next.clone();
            changed["metadata"][key] = json!("other");
            assert!(replacement(&live, &changed.to_string()).is_err());
        }
        assert!(replacement(&live, &format!("{next}\n---\n{next}")).is_err());
        assert!(editable(json!({"kind":"Secret","data":{"value":"sensitive"}})).is_err());
    }

    #[test]
    fn usage_keeps_units_and_missing_samples() {
        let rows = metrics("default pod.1  27m  42Mi\nops agent <unknown> <unknown>").unwrap();
        assert_eq!(rows[0].memory, "42Mi");
        assert_eq!(rows[1].cpu, "<unknown>");
        assert!(metrics("unexpected").is_err());
    }
}
