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

fn parse(data: &[u8]) -> Result<File> {
    let file: File = serde_yaml::from_slice(data).map_err(|e| {
        let Some(location) = e.location() else {
            return anyhow::anyhow!("Invalid containerdesktop.yaml: {e}");
        };
        let (line, column) = (location.line(), location.column());
        let message = e.to_string();
        let reason = message.strip_suffix(&format!(" at line {line} column {column}")).unwrap_or(&message);
        anyhow::anyhow!("Invalid containerdesktop.yaml at line {line}, column {column}: {reason}")
    })?;
    ensure!(
        file.version == 1,
        "Invalid containerdesktop.yaml: version is {}; write version: 1",
        file.version
    );
    ensure!(
        !file.verification.is_empty(),
        "Invalid containerdesktop.yaml: verification lists no recipes; add one, such as test:"
    );
    if let Some(name) = file.verification.keys().find(|n| !valid_name(n)) {
        anyhow::bail!("Invalid containerdesktop.yaml: recipe name {name:?} must be 1-100 printable characters");
    }
    Ok(file)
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
    parse(&data)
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
                let mut file = read(&share.root)?;
                let names: Vec<&str> = file.verification.keys().map(String::as_str).collect();
                let known = names.join(", ");
                let r = file
                    .verification
                    .remove(recipe)
                    .with_context(|| format!("Unknown verification recipe {recipe:?}; containerdesktop.yaml has: {known}"))?;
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

    #[test]
    fn a_broken_recipe_file_says_what_the_parser_found_and_where() {
        let text = "version: 1\nverification:\n  test:\n    profile: dev\n    workspace: copy\n    timeout: 5m\n    step: [{name: Test, run: [make]}]\n";
        let message = parse(text.as_bytes()).err().unwrap().to_string();
        assert!(message.starts_with("Invalid containerdesktop.yaml at line 7, column 5: verification.test: unknown field `step`, expected one of"), "{message}");
        let message = parse(text.replace("step:", "step at line 3:").as_bytes()).err().unwrap().to_string();
        assert!(message.contains("unknown field `step at line 3`, expected one of"), "{message}");
        let message = parse(b"version: 2\nverification: {}\n").err().unwrap().to_string();
        assert!(message.contains("version is 2"), "{message}");
        let message = parse(b"version: 1\nverification: {}\n").err().unwrap().to_string();
        assert!(message.contains("lists no recipes"), "{message}");
        assert!(parse(text.replace("step:", "steps:").as_bytes()).is_ok());
    }

    #[test]
    fn documented_recipes_are_valid() {
        let mut checked = 0;
        for page in [include_str!("../../../docs/cdsbx-yaml.md"), include_str!("../../../docs/mcp.md")] {
            let page = page.replace("\r\n", "\n");
            for block in page.split("```yaml\n").skip(1) {
                let yaml = block.split("```").next().unwrap();
                if !yaml.starts_with("version: 1\nverification:") {
                    continue;
                }
                let file = parse(yaml.as_bytes()).unwrap_or_else(|e| panic!("{yaml}\n{e}"));
                for recipe in file.verification.values() {
                    validate(recipe).unwrap_or_else(|e| panic!("{yaml}\n{e}"));
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 2);
    }
}
