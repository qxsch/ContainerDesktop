//! Syft, Trivy and Grype on demand: what each tool is, where it comes from, and the download of the pinned release
//! the first time it is needed.

use crate::api;
use crate::components::Icon;
use crate::fmt;
use crate::store::Store;
use cd_models::*;
use leptos::prelude::*;

pub fn title(name: &str) -> &'static str {
    match name {
        "syft" => "Syft",
        "trivy" => "Trivy",
        "grype" => "Grype",
        "helm" => "Helm",
        _ => "Tool",
    }
}

/// The first meaningful line of `--version`: `Version: 0.77.0` or `syft 1.58.0` become `0.77.0` and `1.58.0`.
pub fn short_version(text: &str) -> String {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("Application")).unwrap_or_default();
    let line = line.strip_prefix("Version:").unwrap_or(line).trim();
    line.split_whitespace().last().unwrap_or(line).trim_start_matches('v').to_string()
}

pub fn status_line(s: &LocalToolStatus) -> String {
    let name = title(&s.name);
    match (s.installed, s.managed) {
        (true, true) if !s.managed_version.is_empty() => format!("{} installed · {} available", s.managed_version, s.pinned),
        (true, true) => format!("{} · installed by Container Desktop", s.pinned),
        (true, false) => format!("{} · from PATH", short_version(&s.version)),
        (false, _) if !s.pinned.is_empty() => format!("Downloads {name} {} on first use", s.pinned),
        _ => "Not installed".into(),
    }
}

/// Makes sure the tool can run: a copy on PATH or one installed earlier is used as it is, otherwise the pinned
/// release is downloaded.
pub async fn ensure(name: &str) -> Result<LocalToolStatus, String> {
    let status = api::local_tool_status(name).await?;
    if status.installed {
        return Ok(status);
    }
    if status.pinned.is_empty() {
        return Err(format!("{} is not installed. Install it and make sure it is on PATH.", title(name)));
    }
    api::tool_install(name).await
}

/// The download of `name`, while one runs.
pub fn install_progress(store: Store, name: String) -> impl IntoView {
    move || {
        store.tool_installs.with(|m| m.get(&name).cloned()).map(|p| {
            let extracting = p.phase != "download";
            let pct = if p.total > 0 { (p.received as f64 / p.total as f64 * 100.0).min(100.0) } else { 0.0 };
            let text = if extracting {
                format!("Verifying and unpacking {} {}…", title(&p.name), p.version)
            } else {
                format!("Downloading {} {}", title(&p.name), p.version)
            };
            let sub = if extracting || p.total == 0 { String::new() } else { format!("{} of {}", fmt::bytes_si(p.received as f64), fmt::bytes_si(p.total as f64)) };
            view! {
                <div class="tool-progress">
                    <div class="row-between"><span class="pull-title">{text}</span><span class="pull-sub">{sub}</span></div>
                    <div class=if extracting || p.total == 0 { "bar wait" } else { "bar" }><i style=format!("width:{pct:.1}%")></i></div>
                </div>
            }
        })
    }
}

/// A row of Diagnostics: the tool's state with install, update and remove.
#[component]
pub fn ToolRow(status: LocalToolStatus, on_change: Callback<LocalToolStatus>) -> impl IntoView {
    let store = expect_context::<Store>();
    let busy = RwSignal::new(false);
    let name = status.name.clone();
    let run = move |remove: bool| {
        let name = name.clone();
        busy.set(true);
        leptos::task::spawn_local(async move {
            let result = if remove { api::tool_remove(&name).await } else { api::tool_install(&name).await };
            match result {
                Ok(status) => {
                    store.toast(crate::store::ToastKind::Ok, if remove { format!("{} removed", title(&name)) } else { format!("{} {} is ready", title(&name), status.pinned) });
                    on_change.run(status);
                }
                Err(e) => store.toast(crate::store::ToastKind::Bad, e),
            }
            busy.set(false);
        });
    };
    let run_remove = run.clone();
    let can_install = !status.pinned.is_empty();
    let action = match (status.installed, status.managed) {
        _ if !can_install => None,
        (true, true) if !status.managed_version.is_empty() => Some(format!("Update to {}", status.pinned)),
        (true, true) => None,
        (true, false) => Some(format!("Install {}", status.pinned)),
        (false, _) => Some(format!("Install {}", status.pinned)),
    };
    let help = status.install_help.clone();
    view! {
        <div class="diagnostic-tool">
            <span class="names">
                <strong>{title(&status.name)}{status.managed.then(|| view! { <span class="badge accent" style="margin-left:8px">"managed"</span> })}</strong>
                <span>{status_line(&status)}</span>
                {install_progress(store, status.name.clone())}
            </span>
            <span class="tool-actions">
                {action.map(|label| view! {
                    <button class="btn sm" disabled=move || busy.get() on:click=move |_| run(false)><Icon name="download" size=13/>{label}</button>
                })}
                {status.managed.then(|| view! {
                    <button class="btn sm ghost" disabled=move || busy.get() title="Remove the copy Container Desktop installed" on:click=move |_| run_remove(true)><Icon name="trash" size=13/></button>
                })}
                {(!status.installed && !can_install).then(|| view! { <a class="btn sm" href=help target="_blank" rel="noreferrer">"Install guide"</a> })}
            </span>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_read_from_each_tools_banner() {
        assert_eq!(short_version("Version: 0.77.0\nVulnerability DB:\n  Version: 2"), "0.77.0");
        assert_eq!(short_version("syft 1.58.0"), "1.58.0");
        assert_eq!(short_version("Application:  grype\nVersion: 0.124.0"), "0.124.0");
        assert_eq!(short_version("v3.17.1+g980d8ac"), "3.17.1+g980d8ac");
    }
}
