use super::*;
use tokio::sync::oneshot;

pub(super) fn operations_call(call: &Call) -> bool {
    matches!(
        call,
        Call::ContainerStart { .. }
            | Call::ContainerStop { .. }
            | Call::ContainerRestart { .. }
            | Call::ServiceRestart { .. }
            | Call::ComposePreview { .. }
            | Call::ComposeApply { .. }
            | Call::ImagePull { .. }
            | Call::ImageBuild { .. }
            | Call::RegistryManifest { .. }
    )
}

pub(super) fn check_scope(share: &Share, call: &Call) -> Result<()> {
    if matches!(
        call,
        Call::ProjectBuilds { .. }
            | Call::BuildInspect { .. }
            | Call::ImagePackages { .. }
            | Call::ImageSbom { .. }
            | Call::ImageScanReport { .. }
            | Call::ImageCompare { .. }
    ) {
        ensure!(share.access.reports, "Build and image reports not granted");
    }
    if matches!(
        call,
        Call::RegistryManifest { .. } | Call::ImagePull { .. } | Call::ImageBuild { .. }
    ) {
        ensure!(share.access.registry, "Registry requests not granted");
    }
    if operations_call(call) && !matches!(call, Call::RegistryManifest { .. }) {
        ensure!(share.access.operations, "Engine operations not granted");
    }
    Ok(())
}

pub(super) struct Review {
    pub job: Job,
    pub session: String,
    reply: oneshot::Sender<Decision>,
}

impl State {
    pub(super) fn notify(&self) {
        let count = self.reviews.len();
        #[cfg(feature = "sandbox")]
        let count = count
            + self
                .jobs
                .iter()
                .filter(|e| e.job.status == "pending")
                .count();
        self.pending
            .send_if_modified(|old| std::mem::replace(old, count) != count);
    }
}

// A cancelled or timed-out MCP request must never leave an actionable review.
struct Pending<'a> {
    broker: &'a Broker,
    id: String,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let mut s = self.broker.state.lock().unwrap();
        if s.reviews.remove(&self.id).is_some() {
            s.log(LOCAL, "Approval expired", "denied");
            s.notify();
        }
    }
}

impl Broker {
    pub fn pending(&self) -> watch::Receiver<usize> {
        self.state.lock().unwrap().pending.subscribe()
    }

    pub(super) fn review_decision(&self, id: &str, decision: Decision) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        let review = s.reviews.get(id).context("Approval expired or revoked")?;
        ensure!(
            matches!(decision, Decision::Once | Decision::Deny)
                || review.job.report["rememberable"] == true,
            "This operation requires one-time approval"
        );
        let review = s.reviews.remove(id).unwrap();
        s.notify();
        review
            .reply
            .send(decision)
            .map_err(|_| anyhow::anyhow!("Approval expired"))?;
        s.log(
            LOCAL,
            &review.job.kind,
            if decision == Decision::Deny {
                "denied"
            } else {
                "approved"
            },
        );
        Ok(())
    }

    pub(super) async fn authorize(
        &self,
        client: &str,
        session: &str,
        share: &Share,
        action: &str,
        preview: &str,
        rememberable: bool,
    ) -> Result<()> {
        let fingerprint = hash(serde_json::to_vec(&("operation", share, action, preview))?);
        let check = |s: &State| -> Result<()> {
            ensure!(
                s.connected(client, session) && s.share(client, &share.project)? == *share,
                "Project permission changed"
            );
            ensure!(
                self.manager
                    .engine()
                    .is_some_and(|e| e.endpoint == share.endpoint),
                "Engine changed"
            );
            Ok(())
        };
        {
            let s = self.state.lock().unwrap();
            check(&s)?;
            if rememberable
                && (s
                    .grants
                    .get(session)
                    .is_some_and(|g| g.contains(&fingerprint))
                    || s.settings
                        .approvals
                        .get(client)
                        .is_some_and(|g| g.contains(&fingerprint)))
            {
                return Ok(());
            }
        }
        let decision = self
            .ask_desktop(
                client,
                session,
                &share.project,
                action,
                preview,
                rememberable,
            )
            .await?;
        let mut s = self.state.lock().unwrap();
        check(&s)?;
        match decision {
            Decision::Session if rememberable => {
                s.grants
                    .entry(session.into())
                    .or_default()
                    .insert(fingerprint);
            }
            Decision::Always if rememberable => {
                let mut settings = s.settings.clone();
                settings
                    .approvals
                    .entry(client.into())
                    .or_default()
                    .insert(fingerprint);
                self.save(&mut s, settings)?;
            }
            Decision::Once => {}
            _ => bail!("Operation not approved"),
        }
        Ok(())
    }

    pub(super) async fn ask_desktop(
        &self,
        client: &str,
        session: &str,
        project: &str,
        action: &str,
        preview: &str,
        rememberable: bool,
    ) -> Result<Decision> {
        let id = format!("review-{}", random::<12>()?);
        let (reply, rx) = oneshot::channel();
        {
            let mut s = self.state.lock().unwrap();
            ensure!(s.connected(client, session), "Client permission revoked");
            ensure!(s.reviews.len() < 8, "Too many pending reviews");
            let job = Job {
                id: id.clone(),
                project: project.into(),
                client: if s.settings.clients.contains_key(client) {
                    client.into()
                } else {
                    "Sandbox agent".into()
                },
                kind: action.into(),
                status: "pending".into(),
                started: now(),
                plan: preview.into(),
                report: json!({"review":true,"rememberable":rememberable}),
            };
            s.log(&job.client, action, "pending");
            s.reviews.insert(
                id.clone(),
                Review {
                    job,
                    session: session.into(),
                    reply,
                },
            );
            s.notify();
        }
        let _pending = Pending { broker: self, id };
        let decision = tokio::time::timeout(Duration::from_secs(120), rx)
            .await
            .context("Approval expired")?
            .context("Permission revoked")?;
        ensure!(
            decision != Decision::Deny,
            "Operation denied in Container Desktop"
        );
        ensure!(
            self.state.lock().unwrap().connected(client, session),
            "Client permission revoked"
        );
        Ok(decision)
    }
}
