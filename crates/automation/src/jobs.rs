use super::*;
use crate::{
    diagnostics::redact,
    recipe::{self, Plan},
};
use cdsbx::{Host, Input, Launch, Profile, Streams};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Instant,
};

pub(super) struct Entry {
    pub job: Job,
    session: String,
    cancel: Arc<AtomicBool>,
    request: Option<Call>,
    fingerprint: String,
    last_used: Instant,
}

impl Entry {
    pub fn stop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if self.job.status == "pending" {
            self.job.status = "cancelled".into();
        } else if self.job.active() {
            self.job.status = "stopping".into();
        }
    }
}

impl State {
    fn expire_idle(&mut self, id: &str, timeout: Duration, now: Instant) -> Result<()> {
        let executing = self.jobs.iter().any(|entry| {
            entry.job.kind == "exec" && entry.job.active() && entry.job.report["sandbox"] == id
        });
        let entry = self.entry(id)?;
        if entry.job.status == "ready"
            && !executing
            && now.duration_since(entry.last_used) >= timeout
        {
            entry.job.report["disposal"] = json!("idle");
            entry.stop();
            let client = entry.job.client.clone();
            self.log(&client, id, "idle timeout");
        }
        Ok(())
    }

    fn owned(&self, client: &str, id: &str) -> Result<&Job> {
        let job = &self
            .jobs
            .iter()
            .find(|e| e.job.id == id && e.job.client == client)
            .context("Unknown job")?
            .job;
        self.share(client, &job.project)?;
        Ok(job)
    }
    fn entry(&mut self, id: &str) -> Result<&mut Entry> {
        self.jobs
            .iter_mut()
            .find(|e| e.job.id == id)
            .context("Unknown job")
    }
    fn insert(
        &mut self,
        job: Job,
        session: &str,
        request: Option<Call>,
        fingerprint: String,
    ) -> Result<Arc<AtomicBool>> {
        ensure!(
            self.jobs.iter().filter(|e| e.job.active()).count() < 8,
            "Too many active jobs"
        );
        if self.jobs.len() >= 50 {
            let index = self
                .jobs
                .iter()
                .rposition(|e| !e.job.active())
                .context("Job history full")?;
            self.jobs.remove(index);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.log(
            &job.client,
            &format!("{} · {}", job.project, job.kind),
            &job.status,
        );
        self.jobs.push_front(Entry {
            job,
            session: session.into(),
            cancel: cancel.clone(),
            request,
            fingerprint,
            last_used: Instant::now(),
        });
        self.notify();
        Ok(cancel)
    }
}

fn public(job: &Job) -> Value {
    json!({"job":job.id,"project":job.project,"kind":job.kind,"status":job.status,
        "started":job.started,"report":job.report,"untrusted":true})
}

#[test]
fn idle_disposal_waits_for_exec_and_polling_does_not_extend_lifetime() -> Result<()> {
    let mut state = State::default();
    let job = |id: &str, kind: &str, status: &str, report| Job {
        id: id.into(),
        kind: kind.into(),
        status: status.into(),
        report,
        project: "shop".into(),
        client: "agent".into(),
        started: 0,
        plan: String::new(),
    };
    let cancel = state.insert(
        job("vm", "sandbox", "ready", json!({})),
        "s",
        None,
        String::new(),
    )?;
    let timeout = Duration::from_secs(900);
    let end = state.entry("vm")?.last_used + timeout;
    state.expire_idle("vm", timeout, end - Duration::from_secs(1))?;
    assert!(!cancel.load(Ordering::Acquire));
    state.insert(
        job("command", "exec", "running", json!({"sandbox":"vm"})),
        "s",
        None,
        String::new(),
    )?;
    state.expire_idle("vm", timeout, end)?;
    assert!(!cancel.load(Ordering::Acquire));
    state.entry("command")?.job.status = "passed".into();
    assert_eq!(public(&state.entry("vm")?.job)["status"], "ready");
    state.expire_idle("vm", timeout, end)?;
    assert!(cancel.load(Ordering::Acquire));
    assert_eq!(state.entry("vm")?.job.status, "stopping");
    Ok(())
}

fn compare(a: &Job, b: &Job) -> Result<Value> {
    ensure!(
        a.project == b.project
            && [a, b]
                .iter()
                .all(|j| j.kind == "verify" && !j.active() && j.report.get("sourceId").is_some()),
        "Choose two finished verification runs of the same project"
    );
    let drift: Vec<_> = [
        "recipeId",
        "profile",
        "image",
        "runtime",
        "policy",
        "cpus",
        "memoryMiB",
        "diskBytes",
        "dockerImages",
    ]
    .into_iter()
    .filter(|k| a.report[k] != b.report[k])
    .collect();
    let summary = |j: &Job| {
        let mut result = public(j);
        if let Some(steps) = result["report"]["steps"].as_array_mut() {
            for step in steps {
                if let Some(obj) = step.as_object_mut() {
                    obj.remove("output");
                }
            }
        }
        result
    };
    Ok(
        json!({"baseline":summary(a),"candidate":summary(b),"environmentChanges":drift,
        "sourceChanged":a.report["sourceId"] != b.report["sourceId"]}),
    )
}

pub(super) struct Capture {
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    bytes: Vec<u8>,
    truncated: bool,
}

impl Capture {
    pub(super) fn new(cancel: Arc<AtomicBool>, seconds: u64) -> Self {
        Self {
            cancel,
            deadline: Instant::now() + Duration::from_secs(seconds),
            bytes: Vec::new(),
            truncated: false,
        }
    }
    fn check(&self) -> Result<()> {
        ensure!(!self.cancel.load(Ordering::Acquire), "Cancelled");
        ensure!(Instant::now() < self.deadline, "Execution timed out");
        Ok(())
    }
    fn run(
        &mut self,
        host: &Host,
        vm: &str,
        argv: &[String],
        limit: usize,
    ) -> Result<(i32, String)> {
        self.run_checked(host, vm, argv, limit, None)
    }
    pub(super) fn run_checked(
        &mut self,
        host: &Host,
        vm: &str,
        argv: &[String],
        limit: usize,
        execution_id: Option<&str>,
    ) -> Result<(i32, String)> {
        self.check()?;
        self.bytes.clear();
        self.truncated = false;
        let code = host.exec_checked(vm, argv, self, execution_id)?;
        self.check()?;
        let mut text = redact(&String::from_utf8_lossy(&self.bytes));
        if self.truncated || text.len() > limit {
            text.truncate(text.floor_char_boundary(limit.min(text.len())));
            text.push_str("\n[truncated]");
        }
        Ok((code, text))
    }
}

impl Streams for Capture {
    fn poll(&mut self) -> Result<Option<Input>> {
        Ok(self.check().is_err().then_some(Input::Cancel))
    }
    fn output(&mut self, _: bool, bytes: &[u8]) -> Result<()> {
        let n = (32 * 1024 - self.bytes.len()).min(bytes.len());
        self.bytes.extend_from_slice(&bytes[..n]);
        self.truncated |= n < bytes.len();
        Ok(())
    }
}

impl Broker {
    pub(super) fn host(&self) -> Result<Host> {
        Host::open(&self.sandbox_home, &self.runtime)
    }

    pub(super) fn request(
        self: &Arc<Self>,
        client: &str,
        session: &str,
        call: Call,
    ) -> Result<Value> {
        let mut state = self.state.lock().unwrap();
        ensure!(
            client == LOCAL || state.connected(client, session),
            "Client disconnected"
        );
        match &call {
            Call::VerifyStatus { job } => Ok(public(state.owned(client, job)?)),
            Call::VerifyCompare {
                baseline,
                candidate,
            } => compare(
                state.owned(client, baseline)?,
                state.owned(client, candidate)?,
            ),
            Call::VerifyCancel { job } => {
                drop(state);
                self.cancel(Some(client), job)?;
                Ok(json!({"job":job,"cancelRequested":true}))
            }
            Call::SandboxCreate { project, .. } | Call::VerifyRun { project, .. } => {
                let share = state.share(client, project)?;
                if client != LOCAL {
                    match &call {
                        Call::SandboxCreate { profile, .. } => ensure!(
                            share.access.job_profiles.contains_key(profile),
                            "Profile not granted for disposable jobs"
                        ),
                        _ => ensure!(
                            share.access.run_recipes,
                            "Verification requests not granted"
                        ),
                    }
                }
                drop(state);
                let plan = Plan::resolve(&self.host()?, &self.runtime, &share, &call)?;
                let mut state = self.state.lock().unwrap();
                ensure!(
                    client == LOCAL || state.connected(client, session),
                    "Client disconnected"
                );
                ensure!(
                    share == state.share(client, project)?,
                    "Project permissions changed"
                );
                let approved = plan.preapproved
                    || state
                        .settings
                        .approvals
                        .get(client)
                        .is_some_and(|g| g.contains(&plan.fingerprint))
                    || state
                        .grants
                        .get(session)
                        .is_some_and(|g| g.contains(&plan.fingerprint));
                let id = format!("mcp-{}", random::<12>()?);
                let kind = if plan.steps.is_empty() {
                    "sandbox"
                } else {
                    "verify"
                };
                let status = if approved { "running" } else { "pending" };
                let job = Job {
                    id: id.clone(),
                    project: project.clone(),
                    client: client.into(),
                    kind: kind.into(),
                    status: status.into(),
                    started: now(),
                    plan: plan.preview.clone(),
                    report: plan.report.clone(),
                };
                let cancel = state.insert(job, session, Some(call), plan.fingerprint.clone())?;
                drop(state);
                if approved {
                    self.launch(id.clone(), cancel, plan);
                }
                Ok(json!({"job":id,"status":status}))
            }
            Call::SandboxInspect { sandbox }
            | Call::SandboxDiff { sandbox }
            | Call::SandboxDestroy { sandbox }
            | Call::SandboxExec { sandbox, .. } => {
                let vm = state.owned(client, sandbox)?;
                ensure!(
                    vm.kind == "sandbox" && vm.status == "ready",
                    "Sandbox not ready"
                );
                let project = vm.project.clone();
                let parent_cancel = state.entry(sandbox)?.cancel.clone();
                match &call {
                    Call::SandboxDestroy { .. } => {
                        state.entry(sandbox)?.stop();
                        Ok(json!({"sandbox":sandbox,"status":"stopping"}))
                    }
                    Call::SandboxExec { argv, timeout, .. } => {
                        recipe::command(argv)?;
                        let timeout = timeout.unwrap_or(300);
                        ensure!(
                            (1..=3600).contains(&timeout),
                            "Timeout must be 1..3600 seconds"
                        );
                        let id = format!("exec-{}", random::<12>()?);
                        let job = Job {
                            id: id.clone(),
                            project,
                            client: client.into(),
                            kind: "exec".into(),
                            status: "running".into(),
                            started: now(),
                            plan: format!("Command in {sandbox}"),
                            report: json!({"sandbox":sandbox}),
                        };
                        let cancel = state.insert(job, session, None, String::new())?;
                        state.entry(sandbox)?.last_used = Instant::now();
                        let (broker, vm, argv, key) =
                            (self.clone(), sandbox.clone(), argv.clone(), id.clone());
                        thread::spawn(move || {
                            let mut io = Capture {
                                cancel,
                                deadline: Instant::now() + Duration::from_secs(timeout),
                                bytes: vec![],
                                truncated: false,
                            };
                            let start = Instant::now();
                            let result = broker
                                .host()
                                .and_then(|host| io.run(&host, &vm, &argv, 32768))
                                .map(|(code, text)| {
                                    broker.report(&key, |r| {
                                        r["exitCode"] = json!(code);
                                        r["output"] = json!(text);
                                    });
                                    code == 0
                                });
                            broker.finish(&key, result, start);
                        });
                        Ok(json!({"job":id,"status":"running"}))
                    }
                    Call::SandboxInspect { .. } => {
                        state.entry(sandbox)?.last_used = Instant::now();
                        drop(state);
                        let host = self.host()?;
                        let info = host.inspect(sandbox)?;
                        let mut io = Capture {
                            cancel: parent_cancel,
                            deadline: Instant::now() + Duration::from_secs(10),
                            bytes: vec![],
                            truncated: false,
                        };
                        let (code, ps) = io.run(
                            &host,
                            sandbox,
                            &["/bin/ps".into(), "-o".into(), "pid,comm".into()],
                            4096,
                        )?;
                        ensure!(code == 0, "Guest process listing failed");
                        Ok(
                            json!({"sandbox":sandbox,"state":info.state,"memoryMiB":info.memory_mib,"cpus":info.config.cpus(),
                            "network":info.config.network.describe(),"processes":ps,"untrusted":true}),
                        )
                    }
                    Call::SandboxDiff { .. } => {
                        state.entry(sandbox)?.last_used = Instant::now();
                        drop(state);
                        let changes = self.host()?.diff(sandbox)?;
                        Ok(
                            json!({"total":changes.len(),"changes":changes.iter().take(500).collect::<Vec<_>>()}),
                        )
                    }
                    _ => unreachable!(),
                }
            }
            Call::SandboxGuestTools { .. } | Call::SandboxGuestCall { .. } => bail!(
                "Guest MCP tools are only available for a sandbox handed over from Container Desktop, not for job sandboxes"
            ),
            _ => bail!("Not an execution request"),
        }
    }

    pub(super) fn decide(self: &Arc<Self>, id: &str, decision: Decision) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        let entry = s.entry(id)?;
        ensure!(entry.job.status == "pending", "Job is no longer pending");
        let client = entry.job.client.clone();
        if decision == Decision::Deny {
            entry.job.status = "denied".into();
            s.log(&client, id, "denied");
            s.notify();
            return Ok(());
        }
        let (session, project, cancel) = (
            entry.session.clone(),
            entry.job.project.clone(),
            entry.cancel.clone(),
        );
        let call = entry.request.clone().context("Missing execution plan")?;
        let share = s.share(&client, &project)?;
        drop(s);
        let plan = Plan::resolve(&self.host()?, &self.runtime, &share, &call)?;
        let mut s = self.state.lock().unwrap();
        let entry = s.entry(id)?;
        ensure!(entry.job.status == "pending", "Job is no longer pending");
        if entry.fingerprint != plan.fingerprint {
            entry.job.status = "stale".into();
            s.notify();
            bail!("Plan changed. Submit another request to review the new permissions");
        }
        match decision {
            Decision::Session => {
                ensure!(
                    client == LOCAL || s.connected(&client, &session),
                    "Client session ended"
                );
                s.grants
                    .entry(session)
                    .or_default()
                    .insert(plan.fingerprint.clone());
            }
            Decision::Always => {
                let mut settings = s.settings.clone();
                settings
                    .approvals
                    .entry(client.clone())
                    .or_default()
                    .insert(plan.fingerprint.clone());
                self.save(&mut s, settings)?;
            }
            _ => {}
        }
        s.entry(id)?.job.status = "running".into();
        s.notify();
        s.log(&client, id, &format!("approved: {decision:?}"));
        drop(s);
        self.launch(id.into(), cancel, plan);
        Ok(())
    }

    pub(super) fn cancel(&self, client: Option<&str>, id: &str) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        if let Some(owner) = client {
            s.owned(owner, id)?;
        }
        let entry = s.entry(id)?;
        ensure!(entry.job.active(), "Job already completed");
        entry.stop();
        s.notify();
        s.log(client.unwrap_or(LOCAL), id, "stop requested");
        Ok(())
    }

    fn report(&self, id: &str, f: impl FnOnce(&mut Value)) {
        let mut s = self.state.lock().unwrap();
        let entry = s.entry(id).expect("active job retained");
        f(&mut entry.job.report);
    }

    fn finish(&self, id: &str, result: Result<bool>, start: Instant) {
        let mut s = self.state.lock().unwrap();
        let entry = s.entry(id).expect("active job retained");
        let job = &mut entry.job;
        job.report["durationMs"] = json!(start.elapsed().as_millis());
        let status = if entry.cancel.load(Ordering::Acquire) {
            "cancelled"
        } else {
            match result {
                Ok(true) => "passed",
                Ok(false) => "failed",
                Err(_) => "error",
            }
        };
        if let Err(e) = result {
            job.report["error"] = json!(redact(&format!("{e:#}"))
                .chars()
                .take(1024)
                .collect::<String>());
        }
        job.status = status.into();
        let owner = job.client.clone();
        if let Some(parent) = job.report["sandbox"].as_str().map(str::to_owned) {
            if let Ok(vm) = s.entry(&parent) {
                vm.last_used = Instant::now();
            }
        }
        s.log(&owner, id, status);
    }

    fn launch(self: &Arc<Self>, id: String, cancel: Arc<AtomicBool>, plan: Plan) {
        let broker = self.clone();
        thread::spawn(move || {
            let start = Instant::now();
            let mut io = Capture {
                cancel,
                deadline: start + Duration::from_secs(plan.timeout),
                bytes: vec![],
                truncated: false,
            };
            let result = broker.execute(&id, plan, &mut io);
            broker.finish(&id, result, start);
        });
    }

    fn execute(&self, id: &str, plan: Plan, io: &mut Capture) -> Result<bool> {
        io.check()?;
        let host = self.host()?;
        let profile = plan.config.profile;
        let has_workspace = plan.config.workspace.is_some();
        match plan.source {
            Source::WorkingTree => host.create(id, plan.config)?,
            Source::Head => host.create_from_head(id, plan.config)?,
        }
        let outcome = (|| -> Result<bool> {
            if has_workspace {
                let source = host.workspace_fingerprint(id)?;
                self.report(id, |r| r["sourceId"] = json!(source));
            }
            io.check()?;
            let guard = host.start_supervised(id, Launch::Auto)?;
            io.check()?;
            if plan.steps.is_empty() {
                {
                    let mut state = self.state.lock().unwrap();
                    let entry = state.entry(id)?;
                    io.check()?;
                    entry.last_used = Instant::now();
                    entry.job.status = "ready".into();
                }
                while !guard.exited(Duration::from_millis(150))? {
                    self.state.lock().unwrap().expire_idle(
                        id,
                        plan.idle_timeout,
                        Instant::now(),
                    )?;
                    io.check()?;
                }
                guard.wait()?;
                bail!("Sandbox stopped unexpectedly");
            }
            let mut passed = true;
            let limit = (32768 / plan.steps.len()).min(8192);
            for step in plan.steps {
                self.report(id, |r| r["currentStep"] = json!(step.name));
                let start = Instant::now();
                let (code, text) = io.run(&host, id, &step.run, limit)?;
                self.report(id,|r| r["steps"].as_array_mut().unwrap().push(json!({
                    "name":step.name,"exitCode":code,"durationMs":start.elapsed().as_millis(),"output":text
                })));
                if code != 0 {
                    passed = false;
                    break;
                }
            }
            self.report(id, |r| r["currentStep"] = Value::Null);
            let (code, peak) = io.run(
                &host,
                id,
                &[
                    "/bin/cat".into(),
                    "/sys/fs/cgroup/workloads/memory.peak".into(),
                ],
                128,
            )?;
            if code == 0 {
                let bytes = peak
                    .trim()
                    .parse::<u64>()
                    .context("Invalid cgroup memory peak")?;
                self.report(id, |r| r["peakMemoryBytes"] = json!(bytes));
            } else {
                self.report(id, |r| r["memoryUnavailable"] = json!(true));
            }
            if profile == Profile::Docker {
                let args = [
                    "docker",
                    "image",
                    "ls",
                    "--no-trunc",
                    "--format",
                    "{{.Repository}}:{{.Tag}} {{.ID}}",
                ]
                .map(String::from);
                let (code, images) = io.run(&host, id, &args, 8192)?;
                ensure!(code == 0, "Cannot record private Docker images");
                let mut images: Vec<_> = images.lines().collect();
                images.sort_unstable();
                self.report(id, |r| r["dockerImages"] = json!(images));
            }
            let (events, _) = host.network_events(id, 0)?;
            self.report(id, |r| {
                r["observedDenials"] = json!(events
                    .iter()
                    .filter(|e| e.action == cdsbx::policy::EventAction::Deny)
                    .count())
            });
            if !plan.artifacts.is_empty() {
                io.check()?;
                let parent = self.dir.join("artifacts");
                fs::create_dir_all(&parent)?;
                host.export_paths(id, &parent.join(id), &plan.artifacts)
                    .context("Artifact collection failed")?;
                self.report(id, |r| r["artifactsSaved"] = json!(true));
            }
            io.check()?;
            drop(guard);
            Ok(passed)
        })();
        host.stop(id)
            .and_then(|_| host.remove(id))
            .context("VM cleanup failed")?;
        outcome
    }

    pub(super) fn wait_for_cleanup(&self) {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if !self
                .state
                .lock()
                .unwrap()
                .jobs
                .iter()
                .any(|e| e.job.active())
            {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        eprintln!("Timed out waiting for MCP jobs to stop");
    }
}
