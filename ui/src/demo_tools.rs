//! Demo scanners: Syft is on PATH, Trivy and Grype download on first use with simulated progress.

use crate::demo::{arg_str, emit, ok};
use crate::demo_create::sleep;
use cd_models::*;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashSet;

thread_local! {
    static INSTALLED: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
}

const PINS: [(&str, &str, u64); 3] = [("trivy", "0.77.0", 54_285_569), ("syft", "1.58.0", 30_624_992), ("grype", "0.124.0", 32_012_927)];

fn pin(name: &str) -> Option<(&'static str, u64)> {
    PINS.iter().find(|(n, _, _)| *n == name).map(|(_, v, size)| (*v, *size))
}

fn status(name: &str) -> Result<LocalToolStatus, String> {
    let help = match name {
        "helm" => "https://helm.sh/docs/intro/install/",
        "syft" => "https://github.com/anchore/syft#installation",
        "trivy" => "https://trivy.dev/latest/getting-started/installation/",
        "grype" => "https://github.com/anchore/grype#installation",
        _ => return Err("Unsupported local tool.".into()),
    };
    let pinned = pin(name).map(|(v, _)| v.to_string()).unwrap_or_default();
    let managed = INSTALLED.with(|i| i.borrow().contains(name));
    let (installed, version) = match name {
        _ if managed => (true, format!("Version: {pinned}")),
        "helm" => (true, "v3.17.1+g980d8ac".to_string()),
        "syft" => (true, "syft 1.20.0".to_string()),
        _ => (false, String::new()),
    };
    Ok(LocalToolStatus { name: name.into(), installed, version, install_help: help.into(), managed, pinned, managed_version: String::new() })
}

pub(crate) fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    let name = arg_str(args, "name");
    match cmd {
        "local_tool_status" => ok(status(&name)?),
        "tool_remove" => {
            INSTALLED.with(|i| i.borrow_mut().remove(&name));
            ok(status(&name)?)
        }
        _ => Err(format!("{cmd}: not available in the demo")),
    }
}

pub(crate) async fn install(args: &Value) -> Result<String, String> {
    let name = arg_str(args, "name");
    let (version, total) = pin(&name).ok_or("Container Desktop cannot install this tool.")?;
    let progress = |phase: &str, received: u64| {
        emit(
            events::TOOL_INSTALL,
            &ToolInstallProgress { name: name.clone(), version: version.into(), phase: phase.into(), received, total, error: String::new() },
        )
    };
    for step in 0..=24u64 {
        progress("download", total * step / 24);
        sleep(110).await;
    }
    progress("extract", total);
    sleep(700).await;
    INSTALLED.with(|i| i.borrow_mut().insert(name.clone()));
    progress("done", total);
    ok(status(&name)?)
}
