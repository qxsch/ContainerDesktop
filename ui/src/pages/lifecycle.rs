use crate::api;
use crate::components::*;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Edit,
    Duplicate,
    Rename,
    Restart,
    Compose,
    Commit,
    Export,
    Delete,
}

pub(crate) fn controls(state: &str) -> &'static [(&'static str, &'static str, ContainerAction)] {
    use ContainerAction::*;
    match state {
        "running" | "restarting" => &[("pause", "Pause", Pause), ("stop", "Stop", Stop), ("restart", "Restart", Restart)],
        "paused" => &[("play", "Resume", Unpause), ("stop", "Stop", Stop)],
        _ => &[("play", "Start", Start)],
    }
}

pub(crate) fn options(c: &ContainerSummary) -> Vec<(&'static str, &'static str, Action)> {
    if c.is_s2s || managed_container_name(&c.name) {
        return Vec::new();
    }
    let mut list = if c.compose_project.is_some() {
        vec![("stack", "Edit in Compose", Action::Compose)]
    } else {
        vec![("edit", "Edit configuration", Action::Edit), ("tag", "Rename", Action::Rename), ("restart", "Restart policy", Action::Restart)]
    };
    list.extend([
        ("copy", "Duplicate", Action::Duplicate),
        ("save", "Commit as image", Action::Commit),
        ("download", "Export filesystem", Action::Export),
        ("trash", "Delete", Action::Delete),
    ]);
    list
}

pub fn preview(store: Store, edit: &ContainerEdit, changes: ContainerChanges, apply: impl Fn() + Send + Sync + 'static) {
    let old = &edit.source.config;
    let mut items = Vec::new();
    let (title, message, label) = if edit.duplicate {
        let message = "Uses the image, not the original writable layer. Mounted data is shared, not copied. Concurrent writes may damage it. Image defaults may be restored for removed settings.";
        (format!("Duplicate as {}?", edit.config.name), message.to_string(), if edit.config.start { "Duplicate and start" } else { "Duplicate" })
    } else {
        if !changes.live.is_empty() {
            items.push(format!("Can change live: {}", changes.live.join(", ")));
        }
        if changes.recreate.is_empty() {
            (format!("Update {}?", old.name), "Applies live. The container ID and writable layer stay the same.".to_string(), "Apply live")
        } else {
            items.push(format!("Requires recreation: {}", changes.recreate.join(", ")));
            let state = if old.start {
                "The original stops during the switch. Its writable layer is deleted after startup checks. Commit it first to keep those files."
                    .to_string()
            } else {
                format!(
                    "The replacement stays stopped. The original and its writable layer remain as {}-backup-{} with restart disabled.",
                    old.name,
                    short_id(&edit.source.id)
                )
            };
            let message = format!("All changes go on a new container. {state} Volumes are not deleted. Mounts may be written to, even on rollback. Image defaults can return for removed settings.");
            (format!("Recreate {}?", old.name), message, "Recreate")
        }
    };
    if edit.duplicate || !changes.recreate.is_empty() {
        if old.gpus != edit.config.gpus || (edit.duplicate && old.gpus.is_requested()) {
            items.push(format!("GPU assignment: {}", edit.config.gpus.describe()));
        }
        if old.image != edit.config.image || edit.config.pull_always {
            items.push(format!("Image: {}. Existing commands and environment are carried over.", edit.config.image));
        }
        if edit.duplicate || old.ports != edit.config.ports {
            items.extend(edit.config.ports.iter().map(|p| {
                let host = if p.host_port == 0 { "random".into() } else { p.host_port.to_string() };
                format!("Host {host} → {}/{}", p.container_port, p.proto())
            }));
        }
        items
            .extend(edit.config.mounts.iter().map(|m| format!("{} → {} ({})", m.source, m.target, if m.read_only { "read-only" } else { "writable" })));
        items.extend(old.mounts.iter().filter(|m| !edit.config.mounts.contains(m)).map(|m| format!("Detached: {} → {}", m.source, m.target)));
    }
    store.confirm_list(title, message, items, label, !edit.duplicate && !changes.recreate.is_empty(), apply);
}

fn live_change(store: Store, source: &ContainerTemplate, config: ContainerCreate) {
    if config == source.config {
        return;
    }
    let request = ContainerEdit { source: source.clone(), config, duplicate: false };
    store.run(async move {
        let result = api::edit_container(&request, 0).await?;
        Ok(format!("Updated {} in place", result.name))
    });
}

pub(crate) fn open(store: Store, c: &ContainerSummary, action: Action) {
    if !options(c).iter().any(|(_, _, a)| *a == action) || store.busy.with_untracked(|busy| busy.contains(&c.id)) {
        return;
    }
    store.container_create.set(None);
    let id = c.id.clone();
    let name = &c.name;
    match action {
        Action::Compose => {
            store.drawer.set(None);
            if let Some(project) = &c.compose_project {
                crate::pages::compose::open_project(store, project);
            }
            return;
        }
        Action::Commit => {
            return store.prompt(format!("Commit {name} as image"), "Repository[:tag]. Docker briefly pauses a running container. Includes writable files and configuration, possibly secrets, but not mounted data.", format!("{}:snapshot", name.to_lowercase()), "Commit", move |reference| {
                let id = id.clone();
                store.run(async move {
                    let image = api::commit_container(&id, &reference).await?;
                    Ok(format!("Created {reference} ({})", short_id(&image)))
                });
            });
        }
        Action::Export => {
            return store.confirm(format!("Export {name}?"), "Save the flattened filesystem to Downloads as a tar archive. Includes writable files, possibly secrets, but not mounted data, image history or configuration.", "Export", false, move || {
                let id = id.clone();
                store.run(async move { api::export_container(&id).await });
            });
        }
        Action::Delete => {
            return store.confirm(format!("Delete {name}?"), "The container and its writable layer are removed. Named volumes are kept.", "Delete", true,
                move || store.container_action(id.clone(), ContainerAction::Remove));
        }
        _ => {}
    }
    let scope = store.engine_scope();
    leptos::task::spawn_local(async move {
        let source = match api::container_template(&id).await {
            Ok(source) => source,
            Err(e) => return store.toast(ToastKind::Bad, e),
        };
        if store.engine_scope() != scope || store.container_create.with_untracked(Option::is_some) {
            return;
        }
        let old = &source.config;
        match action {
            Action::Rename => {
                store.prompt("Rename container", "New name", old.name.clone(), "Rename", move |name| {
                    live_change(store, &source, ContainerCreate { name, ..source.config.clone() });
                });
            }
            Action::Restart => {
                if old.auto_remove {
                    return store.toast(ToastKind::Info, "Auto-remove containers cannot have a restart policy.");
                }
                let mut choices = vec![
                    ("", "No", "Never restart automatically"),
                    ("always", "Always", "Restart even after the engine restarts"),
                    ("unless-stopped", "Unless stopped", "Keep manually stopped containers stopped"),
                    ("on-failure", "On failure", "Restart after a non-zero exit"),
                ];
                choices.sort_by_key(|(value, ..)| *value != old.restart);
                let choices = choices
                    .into_iter()
                    .map(|(value, label, detail)| {
                        let source = source.clone();
                        Choice::new(label, detail, "Apply", false, move || {
                            live_change(store, &source, ContainerCreate { restart: value.into(), ..source.config.clone() });
                        })
                    })
                    .collect();
                store.choose(format!("Restart policy for {}", old.name), "Applies in place without restarting the container.", choices);
            }
            Action::Edit | Action::Duplicate => {
                let duplicate = matches!(action, Action::Duplicate);
                if let Some(reason) = &source.recreate_blocker {
                    if duplicate {
                        return store.toast(ToastKind::Bad, reason.clone());
                    }
                }
                store.container_create.set(Some(ContainerDialog::Edit { source, duplicate }));
            }
            _ => unreachable!("only template actions need the container configuration"),
        }
    });
}

pub fn actions(c: ContainerSummary, menu: bool) -> AnyView {
    let store = expect_context::<Store>();
    let actions = options(&c);
    if actions.is_empty() {
        return view! { <span class="faint">"Managed infrastructure"</span> }.into_any();
    }
    let c = StoredValue::new(c);
    actions.into_iter().filter(|(_, _, a)| menu || *a != Action::Delete).map(|(icon, label, action)| {
        view! {
            <button class="btn sm" class:danger=action == Action::Delete on:click=move |_| c.with_value(|c| open(store, c, action))>
                <Icon name=icon size=14/>{label}
            </button>
        }
    }).collect_view().into_any()
}

pub fn menu(container: ContainerSummary, x: i32, y: i32) -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="container-menu-wrap" on:click=move |_| store.container_create.set(None)>
            <div class="container-menu" style=format!("left:clamp(8px,{}px,100vw - 236px);top:clamp(8px,{}px,100vh - 280px)", x - 218, y + 8)
                on:click=|ev| ev.stop_propagation()>
                <strong class="ellipsis">{container.name.clone()}</strong>
                {actions(container, true)}
            </div>
        </div>
    }
}
