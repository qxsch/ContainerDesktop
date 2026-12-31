use super::*;
use cdsbx::{Config, Host, Policy};
use std::io::Read;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    version: u32,
    verification: BTreeMap<String, Recipe>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipe {
    profile: String,
    workspace: String,
    timeout: String,
    #[serde(default)]
    network: Option<Network>,
    steps: Vec<Step>,
    #[serde(default)]
    artifacts: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Network {
    mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    domains: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub name: String,
    pub run: Vec<String>,
}

pub struct Plan {
    pub preapproved: bool,
    pub config: Config,
    pub source: Source,
    pub steps: Vec<Step>,
    pub artifacts: Vec<String>,
    pub timeout: u64,
    pub idle_timeout: Duration,
    pub fingerprint: String,
    pub preview: String,
    pub report: Value,
}

fn reason(e: &serde_yaml::Error) -> String {
    let text = e.to_string();
    text.split(" at line ").next().unwrap_or(&text).to_string()
}

fn read(root: &str) -> Result<File> {
    let path = Path::new(root).join("containerdesktop.yaml");
    ensure!(
        path.is_file(),
        "Add containerdesktop.yaml at the shared Git root"
    );
    ensure!(
        path.canonicalize()? == path,
        "Recipe must be a local regular file, not a link"
    );
    let mut data = vec![];
    fs::File::open(path)?.take(65537).read_to_end(&mut data)?;
    ensure!(data.len() <= 65536, "Recipe file exceeds 64 KiB");
    let file: File = serde_yaml::from_slice(&data).map_err(|e| {
        let line = e.location().map(|l| l.line()).unwrap_or_default();
        anyhow::anyhow!("Invalid containerdesktop.yaml at line {line}: {}", reason(&e))
    })?;
    ensure!(
        file.version == 1
            && !file.verification.is_empty()
            && file.verification.keys().all(|n| valid_name(n)),
        "Expected version 1 and named verification recipes"
    );
    Ok(file)
}

pub fn names(root: &str) -> Result<Vec<String>> {
    Ok(read(root)?.verification.into_keys().collect())
}

pub fn command(argv: &[String]) -> Result<()> {
    ensure!(
        !argv.is_empty()
            && !argv[0].is_empty()
            && argv.len() <= 128
            && argv.iter().all(|s| !s.contains('\0')),
        "Expected 1..128 guest command arguments"
    );
    Ok(())
}

fn validate(r: &Recipe) -> Result<u64> {
    ensure!(
        r.workspace == "copy",
        "Verification requires workspace: copy"
    );
    ensure!(valid_name(&r.profile), "Invalid profile");
    let timeout = cdsbx::seconds(&r.timeout)?;
    ensure!(timeout <= 7200, "Maximum timeout is 2h");
    ensure!((1..=32).contains(&r.steps.len()), "Expected 1..32 steps");
    for step in &r.steps {
        ensure!(valid_name(&step.name), "Invalid step name");
        command(&step.run)?;
    }
    ensure!(
        r.artifacts.len() <= 16
            && r.artifacts.iter().all(|p| {
                p.trim_end_matches('/').split('/').all(|part| {
                    !matches!(part, "" | "." | "..")
                        && !part.eq_ignore_ascii_case(".git")
                        && part
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
                })
            }),
        "Expected relative artifact paths within the workspace"
    );
    if let Some(net) = &r.network {
        ensure!(
            matches!(net.mode.as_str(), "none" | "rules" | "hybrid" | "allowlist")
                && net.default.as_deref().is_none_or(|d| d == "deny")
                && net.domains.len() <= 32,
            "Only offline or default-deny HTTPS networking is supported"
        );
    }
    Ok(timeout)
}

pub(super) fn job_eligible(config: &Config) -> bool {
    !config.disposable_jobs_off
        && config.mounts.is_empty()
        && config.publish.is_empty()
        && config.workspace.is_none()
        && !config.git_clone
}

pub(super) fn profile_id(config: &Config, runtime_id: &str) -> Result<String> {
    cdsbx::plan_id(&(config, runtime_id))
}

impl Plan {
    pub fn resolve(host: &Host, runtime: &Path, share: &Share, call: &Call) -> Result<Self> {
        ensure!(
            !share.root.is_empty() || matches!(call, Call::SandboxCreate { .. }),
            "Share a Git workspace before requesting execution"
        );
        ensure!(
            share.root.is_empty()
                || Path::new(&share.root).canonicalize()? == Path::new(&share.root),
            "Workspace location changed"
        );
        let (r, name, source) = match call {
            Call::VerifyRun { recipe, source, .. } => {
                let r = read(&share.root)?
                    .verification
                    .remove(recipe)
                    .context("Unknown verification recipe")?;
                (r, recipe.as_str(), source.unwrap_or_default())
            }
            Call::SandboxCreate { profile, .. } => {
                ensure!(
                    share.access.job_profiles.contains_key(profile),
                    "Profile not granted for disposable jobs"
                );
                (
                    Recipe {
                        profile: profile.clone(),
                        workspace: "copy".into(),
                        timeout: "2h".into(),
                        network: None,
                        steps: Vec::new(),
                        artifacts: Vec::new(),
                    },
                    "",
                    Source::WorkingTree,
                )
            }
            _ => bail!("Expected a sandbox or verification request"),
        };
        let interactive = name.is_empty();
        let timeout = if interactive { 7200 } else { validate(&r)? };
        ensure!(
            valid_name(&r.profile) && r.network.as_ref().is_none_or(|n| n.domains.len() <= 32),
            "Invalid profile or too many hosts"
        );
        let mut config = host.profile(&r.profile)?;
        ensure!(
            config.mounts.is_empty() && config.publish.is_empty(),
            "Live mounts and port publishing are not supported"
        );
        let runtime_id =
            hash(fs::read(runtime.join("runtime.json")).context("Missing cdsbx runtime")?);
        let preapproved = if interactive {
            ensure!(
                !config.disposable_jobs_off,
                "Disposable jobs are turned off in this profile"
            );
            ensure!(
                job_eligible(&config),
                "Disposable jobs require a profile without mounts, ports or a workspace"
            );
            share.access.job_profiles[&r.profile] == profile_id(&config, &runtime_id)?
        } else {
            let policy = match &r.network {
                Some(net) => Policy::from_yaml(serde_yaml::to_value(net)?)?,
                None => Policy::None,
            };
            config.restrict_network(policy)?;
            false
        };
        if !share.root.is_empty() {
            config.workspace_mode(PathBuf::from(&share.root), "copy")?;
        }
        config.check_grants()?;
        let recipe_id = hash(serde_json::to_vec(&r)?);
        let policy_id = hash(serde_json::to_vec(&config.network)?);
        let fingerprint = hash(serde_json::to_vec(&(
            share,
            name,
            &recipe_id,
            &config,
            &runtime_id,
            source,
        ))?);
        let network = config.network.describe();
        let preview = format!(
            "{} · {} CPUs · {} MiB RAM · {} GiB disk · {}s\n{}\n{}\n{}",
            r.profile,
            config.cpus(),
            config.memory_mib(),
            config.disk_bytes() >> 30,
            timeout,
            if share.root.is_empty() {
                "Empty workspace".into()
            } else {
                format!(
                    "Copy {source:?} from {} (including tracked secrets)",
                    share.root
                )
            },
            network.join("\n"),
            if interactive {
                format!("{}Image: {} · Runtime: {runtime_id}\nAllow arbitrary commands inside this private VM. Dispose after {} idle minutes.",
                    if preapproved {""} else {"Profile or runtime changed. Review before allowing access.\n"},
                    config.image.as_deref().unwrap_or(config.profile.name()), share.access.idle_minutes)
            } else {
                format!("Recipe: {name}\n{}", serde_json::to_string_pretty(&r)?)
            }
        );
        let mut report = json!({
            "source":source, "recipe":name,"recipeId":recipe_id,"profile":r.profile,"image":config.image,
            "runtime":runtime_id,"policy":policy_id,"network":network,"timeoutSeconds":timeout,
            "cpus":config.cpus(),"memoryMiB":config.memory_mib(),"diskBytes":config.disk_bytes(),
            "steps":[],"artifacts":r.artifacts,
        });
        if interactive {
            report["idleMinutes"] = json!(share.access.idle_minutes);
        }
        Ok(Self {
            preapproved,
            config,
            source,
            timeout,
            idle_timeout: Duration::from_secs(u64::from(share.access.idle_minutes) * 60),
            steps: r.steps,
            artifacts: r.artifacts,
            fingerprint,
            preview,
            report,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recipes_never_authorize_host_access_or_unbounded_runs() {
        let mut r: Recipe = serde_yaml::from_str("profile: docker\nworkspace: copy\ntimeout: 15m\nsteps: [{name: Test, run: [docker, ps]}]\nartifacts: [reports/]").unwrap();
        assert_eq!(validate(&r).unwrap(), 900);
        r.artifacts[0] = "../outside".into();
        assert!(validate(&r).is_err());
        r.artifacts.clear();
        r.workspace = "rw".into();
        assert!(validate(&r).is_err());
        r.workspace = "copy".into();
        r.timeout = "5d".into();
        assert!(validate(&r).is_err());
        assert!(serde_yaml::from_str::<Network>("mode: hybrid\nenforce: audit").is_err());
        r.network = Some(
            serde_yaml::from_str("mode: rules\ndomains: [github.com, registry.npmjs.org]").unwrap(),
        );
        r.timeout = "15m".into();
        assert!(validate(&r).is_ok());
        r.network = Some(serde_yaml::from_str("mode: rules\ndefault: allow").unwrap());
        assert!(validate(&r).is_err());
    }
}
