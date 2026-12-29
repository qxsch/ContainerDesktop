use super::{own_kubeconfig_path, resources::validate_target, Engine, CONTEXT_NAME};
use anyhow::{anyhow, ensure, Result};
use cd_models::{ForwardStatus, KubeForward};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

struct Job {
    child: Child,
    request: KubeForward,
    output: JoinHandle<()>,
    errors: JoinHandle<()>,
    last_error: Arc<Mutex<String>>,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.output.abort();
        self.errors.abort();
        // The child uses kill_on_drop even on shutdown or a cancelled start.
    }
}

#[derive(Default)]
struct Registry {
    generation: u64,
    jobs: BTreeMap<u16, Job>,
}

#[derive(Default)]
pub struct Forwards(Mutex<Registry>);

fn command(req: &KubeForward) -> Result<Command> {
    let target = &req.target;
    validate_target(&target.namespace, &target.name)?;
    ensure!(matches!(target.resource.as_str(), "pods" | "services"), "Forward a pod or service port.");
    ensure!(req.local != 0 && req.remote != 0, "Use ports from 1 to 65535.");
    let config = own_kubeconfig_path();
    let mut cmd = Command::new("kubectl");
    cmd.env("KUBECONFIG", &config)
        .arg("--kubeconfig")
        .arg(config)
        .args(["--context", CONTEXT_NAME, "port-forward", "--address", "127.0.0.1", "-n", &target.namespace])
        .arg(format!("{}/{}", target.resource, target.name))
        .arg(format!("{}:{}", req.local, req.remote))
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    Ok(cmd)
}

impl Forwards {
    pub async fn start(&self, engine: &Engine, request: KubeForward) -> Result<()> {
        let mut cmd = command(&request)?;
        let generation = {
            let reg = self.0.lock().unwrap();
            ensure!(!reg.jobs.contains_key(&request.local), "Stop the existing forward on that port first.");
            reg.generation
        };
        engine.check_host_config().await?;
        let mut child = cmd.spawn().map_err(|e| anyhow!("Port forwarding requires kubectl on PATH: {e}"))?;
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
        let last_error = Arc::new(Mutex::new(String::new()));
        let detail = last_error.clone();
        let errors = tokio::spawn(async move {
            loop {
                match stderr.next_line().await {
                    Ok(Some(line)) => *detail.lock().unwrap() = line.chars().take(1024).collect(),
                    Ok(None) => break,
                    Err(e) => {
                        *detail.lock().unwrap() = e.to_string();
                        break;
                    }
                }
            }
        });
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(15), stdout.read_line(&mut line))
            .await
            .map_err(|_| anyhow!("Timed out waiting for kubectl port-forward."))??;
        if !line.starts_with(&format!("Forwarding from 127.0.0.1:{} -> ", request.local)) {
            let _ = child.kill().await;
            errors.await?;
            return Err(anyhow!("kubectl did not start forwarding: {} {line}", last_error.lock().unwrap()));
        }
        let output = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await;
        });
        let job = Job { child, request, output, errors, last_error };
        let mut reg = self.0.lock().unwrap();
        ensure!(generation == reg.generation, "Cluster changed during startup.");
        ensure!(!reg.jobs.contains_key(&job.request.local), "Port already forwarded.");
        reg.jobs.insert(job.request.local, job);
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<ForwardStatus>> {
        self.0
            .lock()
            .unwrap()
            .jobs
            .values_mut()
            .map(|job| {
                let error =
                    job.child.try_wait()?.map(|status| format!("kubectl stopped ({status}) {}", job.last_error.lock().unwrap()));
                Ok(ForwardStatus { request: job.request.clone(), error })
            })
            .collect()
    }

    pub fn stop(&self, local: u16) -> Result<()> {
        let mut reg = self.0.lock().unwrap();
        let job = reg.jobs.get_mut(&local).ok_or_else(|| anyhow!("No forward on port {local}."))?;
        if job.child.try_wait()?.is_none() {
            job.child.start_kill()?;
        }
        reg.jobs.remove(&local);
        Ok(())
    }

    pub fn clear(&self) {
        let mut reg = self.0.lock().unwrap();
        reg.generation += 1;
        reg.jobs.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cd_models::KubeObject;
    use tokio::io::AsyncReadExt;

    #[test]
    fn forward_is_loopback_only_and_never_uses_default_context() {
        let mut req = KubeForward {
            target: KubeObject { resource: "pods".into(), namespace: "dev".into(), name: "web".into() },
            local: 8080,
            remote: 80,
        };
        let cmd = command(&req).unwrap();
        let args: Vec<_> = cmd.as_std().get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(&args[..4], &["--kubeconfig", own_kubeconfig_path().to_str().unwrap(), "--context", CONTEXT_NAME]);
        assert_eq!(&args[4..], &["port-forward", "--address", "127.0.0.1", "-n", "dev", "pods/web", "8080:80"]);
        req.local = 0;
        assert!(command(&req).is_err());
        req.local = 8080;
        req.target.resource = "--address".into();
        assert!(command(&req).is_err());
    }

    #[tokio::test]
    async fn stop_and_cluster_cleanup_close_live_child_processes() {
        // Reuse this test binary as a long-running fixture, without a cluster or kubectl.
        const FIXTURE: &str = "CD_FORWARD_CHILD_FIXTURE";
        if std::env::var_os(FIXTURE).is_some() {
            tokio::time::sleep(Duration::from_secs(30)).await;
            return;
        }
        let forwards = Forwards::default();
        for local in [8080, 8081] {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "kube::forward::tests::stop_and_cluster_cleanup_close_live_child_processes"])
                .env(FIXTURE, "1")
                .kill_on_drop(true)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut stdout = child.stdout.take().unwrap();
            let request = KubeForward {
                target: KubeObject { resource: "pods".into(), namespace: "dev".into(), name: "web".into() },
                local,
                remote: 80,
            };
            forwards.0.lock().unwrap().jobs.insert(
                local,
                Job {
                    request,
                    child,
                    output: tokio::spawn(async {}),
                    errors: tokio::spawn(async {}),
                    last_error: Default::default(),
                },
            );
            assert!(forwards.list().unwrap()[0].error.is_none());
            if local == 8080 {
                forwards.stop(local).unwrap();
            } else {
                forwards.clear();
            }
            assert!(forwards.list().unwrap().is_empty());
            tokio::time::timeout(Duration::from_secs(5), stdout.read_to_end(&mut Vec::new())).await.unwrap().unwrap();
        }
    }
}
