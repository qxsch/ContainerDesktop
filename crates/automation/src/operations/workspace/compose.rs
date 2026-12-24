use super::*;
use tokio::io::AsyncWriteExt;

struct Compose {
    file: &'static str,
    body: Vec<u8>,
    services: Vec<Value>,
    containers: Vec<Target>,
    fingerprint: String,
}

fn source(root: &Path) -> Result<(&'static str, Vec<u8>)> {
    let mut selected = None;
    for name in [
        "compose.yaml",
        "compose.yml",
        "docker-compose.yaml",
        "docker-compose.yml",
    ] {
        let path = root.join(name);
        if path.try_exists()? {
            ensure!(
                selected.is_none(),
                "Use a single Compose file in the shared Git root"
            );
            selected = Some((name, read_file(&path, 256 * 1024)?));
        }
    }
    selected.context("No Compose file in the shared Git root")
}

// Parse locally before invoking Compose: even `compose config` can follow
// includes, contact a registry or interpolate secrets from the desktop.
fn document(bytes: &[u8], project: &str) -> Result<Value> {
    let mut doc: Value = serde_yaml::from_slice(bytes).context("Invalid Compose YAML")?;
    ensure!(
        cd_engine::compose::valid_project_name(project)
            && doc.as_object().is_some_and(|o| o
                .keys()
                .all(|k| matches!(k.as_str(), "version" | "name" | "services")))
            && doc.get("name").is_none_or(|v| v == project)
            && !serde_json::to_string(&doc)?.contains('$'),
        "Expected a self-contained Compose project without interpolation"
    );
    let services = doc["services"]
        .as_object_mut()
        .context("Expected Compose services")?;
    ensure!(
        (1..=100).contains(&services.len()),
        "Expected 1..100 services"
    );
    static NAME: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$").unwrap());
    static PORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:(?:(?:127\.0\.0\.1|0\.0\.0\.0):)?[0-9]{1,5}:)?[0-9]{1,5}(?:/(?:tcp|udp))?$",
        )
        .unwrap()
    });
    for (name, s) in services {
        ensure!(NAME.is_match(name), "Invalid service name");
        let service = s.as_object_mut().context("Expected a service definition")?;
        let supported = service.keys().all(|k| {
            matches!(
                k.as_str(),
                "image"
                    | "command"
                    | "entrypoint"
                    | "environment"
                    | "depends_on"
                    | "ports"
                    | "healthcheck"
                    | "restart"
                    | "read_only"
                    | "init"
                    | "working_dir"
                    | "user"
                    | "expose"
                    | "pull_policy"
            )
        });
        ensure!(supported && service.get("pull_policy").is_none_or(|p| p == "never"),
            "Only self-contained image services are supported; no builds, pulls, mounts, host access, external files or privilege options");
        if let Some(policy) = service.get("restart") {
            ensure!(
                matches!(
                    policy.as_str(),
                    Some("no" | "always" | "on-failure" | "unless-stopped")
                ),
                "Unsupported restart policy"
            );
        }
        registry(
            service
                .get("image")
                .and_then(Value::as_str)
                .context("Each service needs an image")?,
        )?;
        if let Some(env) = service.get("environment") {
            ensure!(
                match env {
                    Value::Array(items) => items
                        .iter()
                        .all(|v| v.as_str().is_some_and(|s| s.contains('='))),
                    Value::Object(items) => items
                        .values()
                        .all(|v| v.is_string() || v.is_number() || v.is_boolean()),
                    _ => false,
                },
                "Explicit environment values required; host variables cannot be inherited"
            );
        }
        if let Some(ports) = service.get("ports") {
            ensure!(
                ports.as_array().is_some_and(|items| items.len() <= 64
                    && items.iter().all(|v| {
                        v.as_u64().is_some_and(|p| (1..=65535).contains(&p))
                            || v.as_str().is_some_and(|p| PORT.is_match(p))
                    })),
                "Use individual short-form port mappings"
            );
        }
        service.insert("pull_policy".into(), json!("never"));
    }
    Ok(doc)
}

fn fingerprint(
    share: &Share,
    context: &str,
    file: &str,
    bytes: &[u8],
    services: &[Value],
    containers: &[Target],
) -> Result<String> {
    Ok(hash(serde_json::to_vec(&(
        share,
        context,
        file,
        hash(bytes),
        services,
        containers,
    ))?))
}

impl Request<'_> {
    async fn compose(&self) -> Result<Compose> {
        let (file, bytes) = source(root(self.share)?).context(
            "Use one local, regular Compose file (up to 256 KiB) in the shared Git root",
        )?;
        let doc = document(&bytes, &self.share.project)?;
        let containers = self.select(Selector::Compose).await?;
        let mut services = Vec::new();
        let mut images = BTreeMap::new();
        for (name, service) in doc["services"].as_object().unwrap() {
            let image = service["image"].as_str().unwrap();
            ensure!(
                containers.iter().any(|c| c.image == image),
                "Compose image not in shared project"
            );
            if !images.contains_key(image) {
                let id = self
                    .engine
                    .inspect_image(image)
                    .await
                    .context("A Compose image is missing; pull it separately first")?
                    .id;
                images.insert(image, id);
            }
            services.push(json!({
                "name":name, "image":image, "imageId":images[image],
                "ports":service["ports"], "restart":service["restart"].as_str()
            }));
        }
        let fingerprint = fingerprint(
            self.share,
            &self.engine.context,
            file,
            &bytes,
            &services,
            &containers,
        )?;
        Ok(Compose {
            file,
            body: serde_json::to_vec(&doc)?,
            services,
            containers,
            fingerprint,
        })
    }

    pub(in crate::operations) async fn preview(&self) -> Result<Value> {
        let plan = self.compose().await?;
        self.check()?;
        let token = random::<32>()?;
        let mut s = self.broker.state.lock().unwrap();
        let grants = s.grants.entry(self.session.to_owned()).or_default();
        save_preview(grants, &self.share.project, &token, &plan.fingerprint);
        let mut services = plan.services;
        for service in &mut services {
            for key in ["name", "image", "restart"] {
                if let Some(value) = service[key].as_str() {
                    service[key] = json!(diagnostics::redact(value));
                }
            }
        }
        Ok(json!({
            "project": self.share.project, "preview":token, "fingerprint":plan.fingerprint,
            "services":services, "pull":false, "build":false, "untrusted":true
        }))
    }

    pub(in crate::operations) async fn apply(&self, token: &str) -> Result<Value> {
        let expected = {
            let mut state = self.broker.state.lock().unwrap();
            let grants = state
                .grants
                .get_mut(self.session)
                .context("Preview this project first")?;
            take_preview(grants, &self.share.project, token)?
        };
        let plan = self.compose().await?;
        ensure!(
            expected == plan.fingerprint,
            "Stale Compose preview; preview again"
        );
        let effects = format!(
            "Compose up: create or replace and start these services and create/reuse the project network. \
             Existing service containers will be stopped and replaced, with fresh anonymous volumes. \
             Published ports may be reachable from other hosts. Commands and environment come from this file. \
             No builds, pulls or orphan removal.\nGit root: {:?}\nFile: {}\nFingerprint: {}\nServices: {}\nCurrent project containers: {}",
            self.share.root, plan.file, expected, serde_json::to_string_pretty(&plan.services)?,
            serde_json::to_string_pretty(&plan.containers)?
        );
        self.approve("compose_apply", &effects, false).await?;
        let current = self.compose().await?;
        ensure!(
            expected == current.fingerprint && plan.body == current.body,
            "Compose inputs changed during approval"
        );
        self.check()?;
        let dir =
            tempfile::tempdir_in(&self.broker.dir).context("Cannot stage Compose document")?;
        let mut child = self
            .cli(dir.path())?
            .args([
                "compose",
                "-p",
                &self.share.project,
                "-f",
                "-",
                "up",
                "--detach",
                "--no-build",
                "--pull",
                "never",
                "--force-recreate",
                "--renew-anon-volumes",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .context("Cannot start Docker Compose")?;
        child
            .stdin
            .take()
            .context("Missing Compose input")?
            .write_all(&plan.body)
            .await
            .context("Cannot send approved Compose document")?;
        let status = child
            .wait()
            .await
            .context("Cannot wait for Docker Compose")?;
        ensure!(
            status.success(),
            "Compose apply failed; check for partial completion"
        );
        Ok(json!({"project":self.share.project,"fingerprint":expected,"applied":true}))
    }
}

// Namespaced entries use the same lifetime and revocation path as session
// grants but never match an approval hash. Only the newest token is valid.
fn save_preview(grants: &mut BTreeSet<String>, project: &str, token: &str, fingerprint: &str) {
    let prefix = format!("compose:{}:", hash(project));
    grants.retain(|key| !key.starts_with(&prefix));
    grants.insert(format!("{prefix}{token}:{fingerprint}"));
}

fn take_preview(grants: &mut BTreeSet<String>, project: &str, token: &str) -> Result<String> {
    ensure!(
        token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid preview"
    );
    let prefix = format!("compose:{}:{token}:", hash(project));
    let entry = grants
        .iter()
        .find(|s| s.starts_with(&prefix))
        .cloned()
        .context("Preview expired or already used")?;
    grants.remove(&entry);
    Ok(entry[prefix.len()..].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_pins_hidden_file_contents_engine_and_local_images() {
        let share = Share {
            project: "shop".into(),
            client: "client".into(),
            endpoint: "pipe".into(),
            root: "root".into(),
            logs: false,
            access: Default::default(),
        };
        let stamp = |context: &str, contents: &[u8], image: &str| {
            fingerprint(
                &share,
                context,
                "compose.yaml",
                contents,
                &[json!({"imageId":image})],
                &[],
            )
            .unwrap()
        };
        let original = stamp("ctx", b"environment: [X=1]", "abc");
        assert_ne!(original, stamp("ctx", b"environment: [X=2]", "abc"));
        assert_ne!(original, stamp("other", b"environment: [X=1]", "abc"));
        assert_ne!(original, stamp("ctx", b"environment: [X=1]", "def"));
    }

    #[test]
    fn only_the_last_preview_in_the_session_can_be_used_once() {
        let mut grants = BTreeSet::from(["other-grant".into()]);
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        save_preview(&mut grants, "app", &a, "before");
        save_preview(&mut grants, "app", &b, "after");
        assert!(take_preview(&mut grants, "app", &a).is_err());
        assert!(take_preview(&mut grants, "other", &b).is_err());
        assert_eq!(take_preview(&mut grants, "app", &b).unwrap(), "after");
        assert!(take_preview(&mut grants, "app", &b).is_err());
        assert!(grants.contains("other-grant"));
    }

    #[test]
    fn compose_is_self_contained_and_cannot_pull_or_mount() {
        let yaml = "services:\n  web:\n    image: nginx:1\n    ports: ['127.0.0.1:8080:80']\n";
        let safe = document(yaml.as_bytes(), "shop").unwrap();
        assert_eq!(safe["services"]["web"]["pull_policy"], "never");
        for extra in [
            "name: other",
            "include: [other.yaml]",
            "    privileged: true",
            "    build: .",
            "    volumes: ['/:/host']",
            "    cap_add: [ALL]",
            "    env_file: .env",
            "    network_mode: host",
            "    pull_policy: always",
            "    extends: {file: other.yaml}",
            "    environment: [TOKEN]",
            "    command: ${TOKEN}",
        ] {
            assert!(
                document(format!("{yaml}{extra}").as_bytes(), "shop").is_err(),
                "{extra}"
            );
        }
    }
}
