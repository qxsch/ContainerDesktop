use super::*;
use cd_engine::Engine;
use cd_models::{ContainerAction, ContainerSummary};
use regex::Regex;
use std::sync::LazyLock;

#[cfg(feature = "sandbox")]
mod workspace;

struct Request<'a> {
    broker: &'a Broker,
    client: &'a str,
    session: &'a str,
    share: &'a Share,
    engine: Engine,
}

#[derive(Debug, PartialEq, Serialize)]
struct Target {
    id: String,
    name: String,
    service: Option<String>,
    image: String,
    image_id: String,
}

#[derive(Clone, Copy)]
enum Selector<'a> {
    Container(&'a str),
    Service(&'a str),
    Image(&'a str),
    #[cfg(feature = "sandbox")]
    Compose,
}

fn targets(
    project: &str,
    containers: Vec<ContainerSummary>,
    selector: Selector<'_>,
) -> Result<Vec<Target>> {
    let mut selected = Vec::new();
    for c in containers {
        if c.compose_project.as_deref() != Some(project) {
            continue;
        }
        if c.is_s2s {
            #[cfg(feature = "sandbox")]
            ensure!(!matches!(selector, Selector::Compose), "Reserved project");
            continue;
        }
        let matched = match selector {
            Selector::Container(id) => !id.is_empty() && (id == c.id || id == c.name),
            Selector::Service(name) => {
                !name.is_empty() && c.compose_service.as_deref() == Some(name)
            }
            Selector::Image(image) => c.image == image,
            #[cfg(feature = "sandbox")]
            Selector::Compose => true,
        };
        if matched {
            ensure!(
                c.id.len() == 64 && c.id.bytes().all(|b| b.is_ascii_hexdigit()),
                "Invalid engine container ID"
            );
            selected.push(Target {
                id: c.id,
                name: c.name,
                service: c.compose_service,
                image: c.image,
                image_id: c.image_id,
            });
        }
    }
    ensure!(selected.len() <= 100, "Too many targets");
    if matches!(selector, Selector::Container(_)) {
        ensure!(selected.len() == 1, "Expected one exact project container");
    }
    ensure!(!selected.is_empty(), "Target not in shared project");
    selected.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(selected)
}

// Deliberately narrower than Docker's reference grammar. In particular never treat
// a local image ID, credential, URL or an option as a remote repository.
fn registry(image: &str) -> Result<&str> {
    static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^(?:[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?/)?",
            r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*",
            r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}|@sha256:[0-9a-f]{64})?$"
        ))
        .unwrap()
    });
    ensure!(
        image.len() <= 384
            && !image.starts_with("sha256:")
            && !(image.len() == 64 && image.bytes().all(|b| b.is_ascii_hexdigit()))
            && REFERENCE.is_match(image),
        "Expected a project image reference, not an ID or URL"
    );
    Ok(match image.split_once('/') {
        Some((host, _)) if host.contains(['.', ':']) || host == "localhost" => host,
        _ => "docker.io",
    })
}

impl Request<'_> {
    fn check(&self) -> Result<()> {
        let s = self.broker.state.lock().unwrap();
        ensure!(
            s.connected(self.client, self.session)
                && s.share(self.client, &self.share.project)? == *self.share,
            "Project permission changed"
        );
        ensure!(
            self.broker.manager.engine().is_some_and(|e| {
                e.context == self.engine.context && e.endpoint == self.engine.endpoint
            }),
            "Engine changed"
        );
        Ok(())
    }

    async fn approve(&self, action: &str, effects: &str, rememberable: bool) -> Result<()> {
        let plan = format!(
            "Project: {:?}\nEngine: {:?} ({:?})\n{effects}",
            self.share.project, self.engine.context, self.engine.endpoint
        );
        self.broker
            .authorize(
                self.client,
                self.session,
                self.share,
                action,
                &plan,
                rememberable,
            )
            .await
    }

    async fn select(&self, selector: Selector<'_>) -> Result<Vec<Target>> {
        let all = self
            .engine
            .containers()
            .await
            .context("Cannot list containers")?;
        targets(&self.share.project, all, selector)
    }

    async fn lifecycle(
        &self,
        selector: Selector<'_>,
        action: &str,
        operation: ContainerAction,
    ) -> Result<Value> {
        let selected = self.select(selector).await?;
        let effect = match operation {
            ContainerAction::Start => "Start existing containers with their configured access.",
            ContainerAction::Stop => "Stop containers (force after 10 seconds).",
            _ => "Restart containers (force stop after 10 seconds); service may be interrupted.",
        };
        let details = format!("{effect}\n{}", serde_json::to_string_pretty(&selected)?);
        self.approve(action, &details, true).await?;
        ensure!(
            self.select(selector).await? == selected,
            "Container targets changed"
        );
        for c in &selected {
            self.check()?;
            self.engine
                .action(&c.id, operation)
                .await
                .context("Container action failed; check for partial completion")?;
        }
        Ok(
            json!({"action":action,"containers":selected.iter().map(|c| &c.name).collect::<Vec<_>>()}),
        )
    }

    async fn image(&self, image: &str, action: &str) -> Result<Value> {
        let destination = registry(image)?;
        let selector = Selector::Image(image);
        let targets = self.select(selector).await?;
        let local = self
            .engine
            .inspect_image(image)
            .await
            .context("Local image unavailable")?;
        #[cfg(feature = "sandbox")]
        if action == "image_build" {
            return self.build(image, &local.id, targets).await;
        }
        let effect = match action {
            "image_pull" => "Download layers and update the engine-wide image reference. Existing containers are not recreated.",
            "registry_manifest" => "Read the remote manifest only. No layer download or tag change.",
            _ => bail!("Building requires a shared Git workspace in the full edition"),
        };
        let details = format!(
            "{effect}\nImage: {image} (local {})\nRegistry: {destination} via Docker Engine; its mirrors, authentication and redirects may be used.",
            local.id
        );
        self.approve(action, &details, false).await?;
        self.recheck_image(image, &local.id, &targets).await?;
        if action == "image_pull" {
            self.engine
                .pull_image(image, &|_| {})
                .await
                .context("Image pull failed")?;
            let updated = self
                .engine
                .inspect_image(image)
                .await
                .context("Cannot verify pull")?;
            return Ok(json!({"image":image,"id":updated.id}));
        }
        let manifest = self
            .engine
            .docker()
            .inspect_registry_image(image, None)
            .await
            .context("Registry manifest unavailable")?;
        let descriptor = manifest.descriptor;
        let platforms: Vec<_> = manifest
            .platforms
            .iter()
            .take(64)
            .map(|p| json!({"os":p.os,"architecture":p.architecture,"variant":p.variant}))
            .collect();
        Ok(json!({
            "untrusted":true, "image":image, "registry":destination,
            "digest":descriptor.digest,"bytes":descriptor.size,"mediaType":descriptor.media_type,
            "platforms":platforms,"truncated":manifest.platforms.len()>platforms.len()
        }))
    }

    async fn recheck_image(&self, image: &str, id: &str, selected: &[Target]) -> Result<()> {
        ensure!(
            self.select(Selector::Image(image)).await? == selected
                && self
                    .engine
                    .inspect_image(image)
                    .await
                    .context("Local image unavailable")?
                    .id
                    == id,
            "Project image changed"
        );
        self.check()
    }
}

pub(super) async fn run(
    broker: &Arc<Broker>,
    client: &str,
    session: &str,
    share: &Share,
    engine: Engine,
    call: Call,
) -> Result<Value> {
    let data = serde_json::to_value(&call)?;
    ensure!(
        share.client == client
            && !share.endpoint.is_empty()
            && engine.endpoint == share.endpoint
            && data["arguments"]["project"] == share.project,
        "Operation outside shared project"
    );
    let action = data["tool"].as_str().context("Invalid operation")?;
    let r = Request {
        broker,
        client,
        session,
        share,
        engine,
    };
    match call {
        Call::ContainerStart { container, .. } => {
            r.lifecycle(
                Selector::Container(&container),
                action,
                ContainerAction::Start,
            )
            .await
        }
        Call::ContainerStop { container, .. } => {
            r.lifecycle(
                Selector::Container(&container),
                action,
                ContainerAction::Stop,
            )
            .await
        }
        Call::ContainerRestart { container, .. } => {
            r.lifecycle(
                Selector::Container(&container),
                action,
                ContainerAction::Restart,
            )
            .await
        }
        Call::ServiceRestart { service, .. } => {
            r.lifecycle(
                Selector::Service(&service),
                action,
                ContainerAction::Restart,
            )
            .await
        }
        Call::ImagePull { image, .. }
        | Call::ImageBuild { image, .. }
        | Call::RegistryManifest { image, .. } => r.image(&image, action).await,
        #[cfg(feature = "sandbox")]
        Call::ComposePreview { .. } => r.preview().await,
        #[cfg(feature = "sandbox")]
        Call::ComposeApply { preview, .. } => r.apply(&preview).await,
        #[cfg(not(feature = "sandbox"))]
        Call::ComposePreview { .. } | Call::ComposeApply { .. } => {
            bail!("Compose requires a shared Git workspace in the full edition")
        }
        _ => bail!("Invalid operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(project: &str, name: &str, id: &str) -> ContainerSummary {
        ContainerSummary {
            compose_project: Some(project.to_string()),
            compose_service: Some("web".into()),
            image: "nginx:1".into(),
            name: name.into(),
            id: id.repeat(64),
            ..Default::default()
        }
    }

    #[test]
    fn scope_uses_exact_labels_and_full_ids_and_rechecks_replicas() {
        let web = member("shop", "shop-web-1", "a");
        let other = member("shop-staging", "other", "b");
        let reserved = ContainerSummary {
            is_s2s: true,
            ..member("shop", "private", "c")
        };
        let mut all = vec![web, other, reserved];
        for name in ["shop-web", "aaaaaaaaaaaa", "other", "private", ""] {
            assert!(targets("shop", all.clone(), Selector::Container(name)).is_err());
        }
        assert!(targets("shop", all.clone(), Selector::Image("nginx")).is_err());
        let service = Selector::Service("web");
        let selected = targets("shop", all.clone(), service).unwrap();
        assert_eq!(selected.len(), 1);
        all[0].id = "d".repeat(64);
        assert_ne!(selected, targets("shop", all, service).unwrap());
    }

    #[test]
    fn registry_requires_a_repository_not_a_url_option_or_local_id() {
        for image in [
            "--all",
            "sha256:abc",
            "https://host/x",
            "x@y/repo",
            "host/../a",
            "a?x=1",
            "a\nb",
        ] {
            assert!(registry(image).is_err(), "{image}");
        }
        assert_eq!(registry("org/alpine:3").unwrap(), "docker.io");
        assert_eq!(
            registry("example.org:5000/team/app:v2").unwrap(),
            "example.org:5000"
        );
    }
}
