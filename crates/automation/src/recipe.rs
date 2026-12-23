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
    pub config: Config,
    pub source: Source,
    pub steps: Vec<Step>,
    pub artifacts: Vec<String>,
    pub timeout: u64,
    pub fingerprint: String,
    pub preview: String,
    pub report: Value,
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
        anyhow::anyhow!(
            "Invalid containerdesktop.yaml at line {line}; check the verification schema"
        )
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
            matches!(net.mode.as_str(), "none" | "hybrid" | "allowlist")
                && net.default.as_deref().is_none_or(|d| d == "deny")
                && net.domains.len() <= 32,
            "Only offline or default-deny HTTPS networking is supported"
        );
    }
    Ok(timeout)
}

impl Plan {
    pub fn resolve(host: &Host, runtime: &Path, share: &Share, call: &Call) -> Result<Self> {
        ensure!(
            !share.root.is_empty(),
            "Share a Git workspace before requesting execution"
        );
        ensure!(
            Path::new(&share.root).canonicalize()? == Path::new(&share.root),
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
            Call::SandboxCreate {
                profile, domains, ..
            } => {
                let domains = domains.clone().unwrap_or_default();
                let network = (!domains.is_empty()).then_some(Network {
                    mode: "hybrid".into(),
                    default: Some("deny".into()),
                    domains,
                });
                (
                    Recipe {
                        profile: profile.clone(),
                        workspace: "copy".into(),
                        timeout: "2h".into(),
                        network,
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
        config.workspace_mode(PathBuf::from(&share.root), "copy")?;
        let policy = match &r.network {
            Some(net) => Policy::from_yaml(serde_yaml::to_value(net)?)?,
            None => Policy::None,
        };
        config.restrict_network(policy)?;
        config.check_grants()?;
        let runtime_id =
            hash(fs::read(runtime.join("runtime.json")).context("Missing cdsbx runtime")?);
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
            "{} · {} CPUs · {} MiB RAM · {} GiB disk · {}s\nCopy {:?} from {}\n{}\n{}",
            r.profile,
            config.cpus(),
            config.memory_mib(),
            config.disk_bytes() >> 30,
            timeout,
            source,
            share.root,
            network.join("\n"),
            if interactive {
                "Allow arbitrary commands inside this private VM until stopped. Tracked files (including tracked secrets) are copied.".into()
            } else {
                format!("Recipe: {name}\n{}", serde_json::to_string_pretty(&r)?)
            }
        );
        let report = json!({
            "source":source, "recipe":name,"recipeId":recipe_id,"profile":r.profile,"image":config.image,
            "runtime":runtime_id,"policy":policy_id,"network":network,"timeoutSeconds":timeout,
            "cpus":config.cpus(),"memoryMiB":config.memory_mib(),"diskBytes":config.disk_bytes(),
            "steps":[],"artifacts":r.artifacts,
        });
        Ok(Self {
            config,
            source,
            timeout,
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
    }
}
