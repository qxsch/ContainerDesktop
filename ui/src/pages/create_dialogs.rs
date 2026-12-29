//! The New container and New volume dialogs.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::pages::net_dialogs::parse_labels;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use wasm_bindgen::JsValue;

/// The entry of a volume picker that opens the New volume dialog.
const NEW_VOLUME: &str = "__new__";

static ROW_ID: AtomicU32 = AtomicU32::new(1);

fn next_id() -> u32 {
    ROW_ID.fetch_add(1, Ordering::Relaxed)
}

fn is_blank(text: RwSignal<String>) -> bool {
    text.with_untracked(|t| t.trim().is_empty())
}

fn text_signal() -> RwSignal<String> {
    RwSignal::new(String::new())
}

pub(super) fn pull_progress(progress: PullProgress) -> impl IntoView {
    let percent = progress.percent();
    let mut detail = vec![progress.status];
    if progress.total > 0 {
        detail.push(format!("{} of {}", fmt::bytes_si(progress.current as f64), fmt::bytes_si(progress.total as f64)));
    }
    if progress.layers > 0 {
        detail.push(format!("{} of {} layers", progress.layers_done, progress.layers));
    }
    view! {
        <div class="pull">
            <div class="pull-head"><Icon name="download" size=15/><strong class="mono">{format!("Pulling {}", progress.image)}</strong></div>
            <div class=if percent.is_some() { "bar" } else { "bar wait" }><i style=percent.map(|p| format!("width:{p:.1}%")).unwrap_or_default()></i></div>
            <div class="pull-sub">{detail.join(" · ")}</div>
        </div>
    }
}

#[derive(Clone, Copy)]
struct PortRow {
    id: u32,
    host_ip: RwSignal<String>,
    host_port: RwSignal<String>,
    container_port: RwSignal<String>,
    proto: RwSignal<String>,
}

impl PortRow {
    fn new() -> Self {
        Self { id: next_id(), host_ip: text_signal(), host_port: text_signal(), container_port: text_signal(), proto: RwSignal::new("tcp".to_string()) }
    }
    fn is_empty(&self) -> bool {
        is_blank(self.host_ip) && is_blank(self.host_port) && is_blank(self.container_port)
    }
}

#[derive(Clone, Copy)]
struct EnvRow {
    id: u32,
    name: RwSignal<String>,
    value: RwSignal<String>,
}

impl EnvRow {
    fn new() -> Self {
        Self { id: next_id(), name: text_signal(), value: text_signal() }
    }
    fn is_empty(&self) -> bool {
        is_blank(self.name) && is_blank(self.value)
    }
}

#[derive(Clone, Copy)]
struct MountRow {
    id: u32,
    kind: RwSignal<MountKind>,
    source: RwSignal<String>,
    target: RwSignal<String>,
    read_only: RwSignal<bool>,
}

impl MountRow {
    fn new() -> Self {
        Self { id: next_id(), kind: RwSignal::new(MountKind::Volume), source: text_signal(), target: text_signal(), read_only: RwSignal::new(false) }
    }
    fn is_empty(&self) -> bool {
        is_blank(self.source) && is_blank(self.target)
    }
}

fn parse_port(text: &str, what: &str) -> Result<u16, String> {
    match text.trim().parse::<u16>() {
        Ok(port) if port > 0 => Ok(port),
        _ => Err(format!("{what} is a port number from 1 to 65535, not \"{}\".", text.trim())),
    }
}

/// Volumes the engine names itself are 64 hex digits long; show the first 12.
fn display_name(name: &str) -> String {
    if name.len() == 64 && name.chars().all(|c| c.is_ascii_hexdigit()) { name[..12].to_string() } else { name.to_string() }
}

/// Puts a picker back on `value`; the browser leaves it on the entry that was chosen.
fn reset_select(ev: &web_sys::Event, value: &str) {
    if let Some(target) = ev.target() {
        let _ = js_sys::Reflect::set(&target, &JsValue::from_str("value"), &JsValue::from_str(value));
    }
}

#[component]
pub fn CreateDialogs() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        {move || store.container_create.get().map(|dialog| match dialog {
            ContainerDialog::Menu { container, x, y } => super::lifecycle::menu(container, x, y).into_any(),
            ContainerDialog::New(image) => {
                let initial = ContainerCreate { image, start: true, ..Default::default() };
                view! { <CreateContainerDialog initial=initial source=None duplicate=false/> }.into_any()
            }
            ContainerDialog::Edit { source, duplicate } => {
                let initial = if duplicate { store.containers.with_untracked(|cs| source.duplicate(cs)) } else { source.config.clone() };
                view! { <CreateContainerDialog initial=initial source=Some(source) duplicate=duplicate/> }.into_any()
            }
        })}
        {move || store.volume_create.get().map(|target| view! { <CreateVolumeDialog target=target/> })}
    }
}

#[component]
fn CreateContainerDialog(initial: ContainerCreate, source: Option<ContainerTemplate>, duplicate: bool) -> impl IntoView {
    let store = expect_context::<Store>();
    let editing = source.is_some() && !duplicate;
    let title = match &source {
        None => "New container".into(),
        Some(s) if duplicate => format!("Duplicate {}", s.config.name),
        Some(s) => format!("Edit {}", s.config.name),
    };
    let blocker = source.as_ref().and_then(|s| s.recreate_blocker.clone());
    let gpu_locked = source.as_ref().is_some_and(|s| s.gpu_locked);
    let source = StoredValue::new(source);
    let prefilled = !initial.image.is_empty();
    let image = RwSignal::new(initial.image);
    let name = RwSignal::new(initial.name);
    let command = RwSignal::new(initial.command);
    let ports: RwSignal<Vec<PortRow>> = RwSignal::new(initial.ports.into_iter().map(|p| PortRow {
        id: next_id(), proto: RwSignal::new(p.proto().into()), host_ip: RwSignal::new(p.host_ip),
        host_port: RwSignal::new(if p.host_port == 0 { String::new() } else { p.host_port.to_string() }),
        container_port: RwSignal::new(p.container_port.to_string()),
    }).collect());
    let envs: RwSignal<Vec<EnvRow>> = RwSignal::new(initial.env.into_iter().map(|e| EnvRow {
        id: next_id(), name: RwSignal::new(e.name), value: RwSignal::new(e.value),
    }).collect());
    let mounts: RwSignal<Vec<MountRow>> = RwSignal::new(initial.mounts.into_iter().map(|m| MountRow {
        id: next_id(), kind: RwSignal::new(m.kind), source: RwSignal::new(m.source),
        target: RwSignal::new(m.target), read_only: RwSignal::new(m.read_only),
    }).collect());
    let network = RwSignal::new(initial.network);
    let restart = RwSignal::new(initial.restart);
    let start = RwSignal::new(initial.start);
    let interactive = RwSignal::new(initial.interactive);
    let auto_remove = RwSignal::new(initial.auto_remove);
    let more = RwSignal::new(false);
    let entrypoint = RwSignal::new(initial.entrypoint);
    let working_dir = RwSignal::new(initial.working_dir);
    let user = RwSignal::new(initial.user);
    let memory = RwSignal::new(if initial.memory_mb == 0 { String::new() } else { initial.memory_mb.to_string() });
    let cpus = RwSignal::new(if initial.cpus == 0.0 { String::new() } else { initial.cpus.to_string() });
    let labels = RwSignal::new(initial.labels.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("\n"));
    let pull_always = RwSignal::new(false);
    let gpus = RwSignal::new(initial.gpus);
    let volumes: RwSignal<Vec<String>> = RwSignal::new(mounts.with_untracked(|rows| rows.iter()
        .filter(|m| m.kind.get_untracked() == MountKind::Volume).map(|m| m.source.get_untracked()).collect()));
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    // A request goes on when the dialog is closed, so it must not touch the dialog's state then.
    let open = Arc::new(AtomicBool::new(true));
    {
        let open = open.clone();
        on_cleanup(move || open.store(false, Ordering::Relaxed));
    }
    {
        let open = open.clone();
        let scope = store.engine_scope();
        leptos::task::spawn_local(async move {
            let (images, networks, available) = futures_util::join!(api::list_images(), api::list_networks(), api::list_volumes());
            if !open.load(Ordering::Relaxed) || store.engine_scope() != scope {
                return;
            }
            match images {
                Ok(list) => {
                    store.images.set(list);
                    store.images_loaded.set(true);
                }
                Err(e) => store.toast(ToastKind::Bad, format!("Cannot list images: {e}")),
            }
            match networks {
                Ok(list) => store.networks.set(list),
                Err(e) => store.toast(ToastKind::Bad, format!("Cannot list networks: {e}")),
            }
            match available {
                Ok(list) => {
                    let mut names = volumes.get_untracked();
                    names.extend(list.into_iter().filter(|v| !v.managed).map(|v| v.name));
                    names.sort();
                    names.dedup();
                    volumes.set(names);
                }
                Err(e) => store.toast(ToastKind::Bad, format!("Cannot list volumes: {e}")),
            }
        });
    }

    let first_field = NodeRef::<leptos::html::Input>::new();
    let name_field = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(field) = if prefilled { name_field.get() } else { first_field.get() } {
            let _ = field.focus();
        }
    });

    let known_images = Memo::new(move |_| {
        let mut tags: Vec<String> = store.images.with(|l| l.iter().flat_map(|i| i.repo_tags.iter().cloned()).collect());
        tags.sort();
        tags.dedup();
        tags
    });
    let networks = Memo::new(move |_| {
        let mut names = store.networks.with(|l| l.iter().filter(|n| !n.builtin).map(|n| n.name.clone()).collect::<Vec<_>>());
        let current = network.get();
        if !matches!(current.as_str(), "" | "host" | "none") && !names.contains(&current) {
            names.push(current);
        }
        names
    });
    // Whether the engine has the image already; unknown until the image list is in or for a digest.
    let on_machine = move || {
        let reference = image.get();
        let reference = reference.trim();
        if reference.is_empty() || reference.contains('@') || !store.images_loaded.get() {
            return None;
        }
        let wanted = canonical_image(reference);
        Some(known_images.with(|tags| tags.iter().any(|t| canonical_image(t) == wanted)))
    };

    let new_volume_for = move |row: MountRow| {
        store.volume_create.set(Some(VolumeTarget {
            on_created: Some(Callback::new(move |created: String| {
                volumes.update(|list| {
                    if !list.contains(&created) {
                        list.push(created.clone());
                        list.sort();
                    }
                });
                row.source.set(created);
            })),
        }));
    };

    let close = move || store.close_container_dialog();

    let collect = move || -> Result<ContainerCreate, String> {
        let mut published = Vec::new();
        for row in ports.get_untracked().into_iter().filter(|r| !r.is_empty()) {
            let host = row.host_port.get_untracked();
            published.push(PortSpec {
                host_ip: row.host_ip.get_untracked().trim().to_string(),
                host_port: if host.trim().is_empty() { 0 } else { parse_port(&host, "The host port")? },
                container_port: parse_port(&row.container_port.get_untracked(), "The container port")?,
                proto: row.proto.get_untracked(),
            });
        }
        let env = envs
            .get_untracked()
            .into_iter()
            .filter(|r| !r.is_empty())
            .map(|r| EnvSpec { name: r.name.get_untracked().trim().to_string(), value: r.value.get_untracked() })
            .collect();
        let mount_specs = mounts
            .get_untracked()
            .into_iter()
            .filter(|r| !r.is_empty())
            .map(|r| MountSpec { kind: r.kind.get_untracked(), source: r.source.get_untracked().trim().to_string(), target: r.target.get_untracked().trim().to_string(), read_only: r.read_only.get_untracked() })
            .collect();
        let memory_mb = match memory.get_untracked().trim() {
            "" => 0,
            text => text.parse::<u64>().map_err(|_| "The memory limit is a number of megabytes, such as 512.".to_string())?,
        };
        let cpu_limit = match cpus.get_untracked().trim() {
            "" => 0.0,
            text => text.parse::<f64>().map_err(|_| "The CPU limit is a number of CPUs, such as 1.5.".to_string())?,
        };
        let label_text = labels.get_untracked();
        let parsed_labels = parse_labels(&label_text);
        if (editing || duplicate) && parsed_labels.len() != label_text.lines().filter(|l| !l.trim().is_empty()).count() {
            return Err("Use one key=value per label, with a different key on each line.".into());
        }
        let request = ContainerCreate {
            image: image.get_untracked().trim().to_string(),
            name: name.get_untracked().trim().to_string(),
            command: command.get_untracked().trim().to_string(),
            entrypoint: entrypoint.get_untracked().trim().to_string(),
            ports: published,
            env,
            mounts: mount_specs,
            network: network.get_untracked(),
            restart: restart.get_untracked(),
            working_dir: working_dir.get_untracked().trim().to_string(),
            user: user.get_untracked().trim().to_string(),
            memory_mb,
            cpus: cpu_limit,
            interactive: interactive.get_untracked(),
            auto_remove: auto_remove.get_untracked(),
            start: start.get_untracked(),
            pull_always: pull_always.get_untracked(),
            labels: parsed_labels,
            gpus: gpus.get_untracked(),
        };
        request.validate()?;
        Ok(request)
    };

    let apply = move |request: ContainerCreate, edit: Option<ContainerEdit>| {
        busy.set(true);
        error.set(None);
        let request_id = crate::data::begin_pull(store.pull);
        let scope = store.engine_scope();
        let open = open.clone();
        leptos::task::spawn_local(async move {
            let result = match &edit {
                Some(edit) => api::edit_container(edit, request_id).await,
                None => api::create_container(&request, request_id).await,
            };
            crate::data::finish_pull(request_id);
            let still_open = open.load(Ordering::Relaxed) && store.engine_scope() == scope;
            match result {
                Ok(created) => {
                    let what = if editing { "updated" } else if created.started { "started" } else { "created" };
                    store.toast(ToastKind::Ok, format!("Container {} {what}", created.name));
                    if let Some(edit) = edit.filter(|_| editing && still_open) {
                        if edit.source.id != created.id && store.drawer.get_untracked().as_ref() == Some(&edit.source.id) {
                            store.open_container(created.id, Some("config"));
                        }
                    }
                    if still_open {
                        store.container_create.set(None);
                        if store.page.get_untracked() != Page::Containers {
                            store.go(Page::Containers);
                        }
                    }
                    store.reload();
                }
                Err(e) if still_open => {
                    error.set(Some(e));
                    busy.set(false);
                }
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        });
    };

    let submit = move |_| {
        let request = match collect() {
            Ok(request) => request,
            Err(e) => return error.set(Some(e)),
        };
        let Some(source) = source.get_value() else {
            return apply(request, None);
        };
        let edit = ContainerEdit { source, config: request.clone(), duplicate };
        let changes = match edit.changes() {
            Ok(changes) => changes,
            Err(e) => return error.set(Some(e)),
        };
        if duplicate || !changes.recreate.is_empty() {
            if let Err(e) = store.containers.with_untracked(|cs| edit.check_conflicts(cs)) {
                return error.set(Some(e));
            }
        }
        let apply = apply.clone();
        super::lifecycle::preview(store, &edit, changes, {
            let edit = edit.clone();
            move || apply(request.clone(), Some(edit.clone()))
        });
    };

    let pulling = move || store.pull.with(|(_, p)| p.as_ref().is_some_and(|p| !p.done));
    let pull_block = move || {
        if !busy.get() {
            return None;
        }
        store.pull.get().1.filter(|p| !p.done).map(pull_progress)
    };

    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>{title}</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                </div>
                <div class="modal-body pad">
                    {blocker.map(|reason| view! { <p class="field-hint">{format!("In-place changes only. {reason}")}</p> })}
                    {duplicate.then(|| view! { <p>"Standalone copy. Host ports are reset to random. Review shared mounts before starting."</p> })}
                    <div class="form-grid">
                        <div class="field span-2">
                            <label class="field-label field-label-row">
                                <span>"Image"</span>
                                {move || on_machine().map(|local| if local {
                                    view! { <span class="badge ok">"On this machine"</span> }.into_any()
                                } else {
                                    view! { <span class="badge info">"Not here yet · pulled first"</span> }.into_any()
                                })}
                            </label>
                            <input class="input mono" list="cd-image-options" placeholder="nginx:latest or ghcr.io/org/app:1.2" node_ref=first_field prop:value=move || image.get() on:input=move |ev| image.set(event_target_value(&ev))/>
                            <datalist id="cd-image-options">
                                {move || known_images.get().into_iter().map(|tag| view! { <option value=tag></option> }).collect_view()}
                            </datalist>
                        </div>
                        <div class="field">
                            <label class="field-label">{if editing || duplicate { "Name" } else { "Name (optional)" }}</label>
                            <input class="input" placeholder="web" node_ref=name_field prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev))/>
                        </div>
                        <div class="field">
                            <label class="field-label">"Command (optional)"</label>
                            <input class="input mono" placeholder="the image's own command" title="Split like a shell: sh -c 'echo hello'" prop:value=move || command.get() on:input=move |ev| command.set(event_target_value(&ev))/>
                        </div>
                    </div>

                    <div class="sect">
                        <div class="sect-head">
                            <span class="field-label">"Ports"</span>
                            <button class="btn ghost sm" on:click=move |_| ports.update(|p| p.push(PortRow::new()))><Icon name="plus" size=14/>"Add port"</button>
                        </div>
                        {move || ports.with(|p| p.is_empty()).then(|| view! { <div class="sect-empty">"Publish a container port to reach it from this machine."</div> })}
                        {move || (!ports.with(|p| p.is_empty())).then(|| view! {
                            <div class="row-grid ports row-head"><span>"Host address"</span><span>"Host port"</span><span></span><span>"Container port"</span><span>"Protocol"</span><span></span></div>
                        })}
                        <div class="rows">
                            <For each=move || ports.get() key=|r| r.id let:row>
                                <div class="row-grid ports">
                                    <input class="input mono" placeholder="all addresses" prop:value=move || row.host_ip.get() on:input=move |ev| row.host_ip.set(event_target_value(&ev))/>
                                    <input class="input mono" placeholder="random" prop:value=move || row.host_port.get() on:input=move |ev| row.host_port.set(event_target_value(&ev))/>
                                    <span class="row-arrow"><Icon name="chevron-right" size=14/></span>
                                    <input class="input mono" placeholder="80" prop:value=move || row.container_port.get() on:input=move |ev| row.container_port.set(event_target_value(&ev))/>
                                    <select class="input" prop:value=move || row.proto.get() on:change=move |ev| row.proto.set(event_target_value(&ev))>
                                        <option value="tcp">"TCP"</option>
                                        <option value="udp">"UDP"</option>
                                        <option value="sctp">"SCTP"</option>
                                    </select>
                                    <button class="btn ghost icon-only sm" title="Remove" on:click=move |_| ports.update(|p| p.retain(|r| r.id != row.id))><Icon name="x" size=14/></button>
                                </div>
                            </For>
                        </div>
                    </div>

                    <div class="sect">
                        <div class="sect-head">
                            <span class="field-label">"Volumes and folders"</span>
                            <button class="btn ghost sm" on:click=move |_| mounts.update(|m| m.push(MountRow::new()))><Icon name="plus" size=14/>"Add mount"</button>
                        </div>
                        {move || mounts.with(|m| m.is_empty()).then(|| view! { <div class="sect-empty">"Keep data in a volume, or share a folder from this machine."</div> })}
                        {move || (!mounts.with(|m| m.is_empty())).then(|| view! {
                            <div class="row-grid mounts row-head"><span>"Type"</span><span>"Volume or folder"</span><span>"Container path"</span><span class="center">"Read-only"</span><span></span></div>
                        })}
                        <div class="rows">
                            <For each=move || mounts.get() key=|r| r.id let:row>
                                <div class="row-grid mounts">
                                    <select class="input" prop:value=move || if row.kind.get() == MountKind::Bind { "bind" } else { "volume" } on:change=move |ev| {
                                        row.kind.set(if event_target_value(&ev) == "bind" { MountKind::Bind } else { MountKind::Volume });
                                        row.source.set(String::new());
                                    }>
                                        <option value="volume">"Volume"</option>
                                        <option value="bind">"Folder"</option>
                                    </select>
                                    {move || match row.kind.get() {
                                        MountKind::Volume => view! {
                                            <select class="input" on:change=move |ev| {
                                                let picked = event_target_value(&ev);
                                                if picked == NEW_VOLUME {
                                                    reset_select(&ev, &row.source.get_untracked());
                                                    new_volume_for(row);
                                                } else {
                                                    row.source.set(picked);
                                                }
                                            }>
                                                <option value="" prop:selected=move || row.source.with(|s| s.is_empty())>"Choose a volume…"</option>
                                                {move || volumes.get().into_iter().map(|volume| {
                                                    let chosen = volume.clone();
                                                    let label = display_name(&volume);
                                                    view! { <option value=volume.clone() prop:selected=move || row.source.with(|s| *s == chosen)>{label}</option> }
                                                }).collect_view()}
                                                <option value=NEW_VOLUME>"+ New volume…"</option>
                                            </select>
                                        }.into_any(),
                                        MountKind::Bind => view! {
                                            <input class="input mono" placeholder=crate::platform::example_folder() prop:value=move || row.source.get() on:input=move |ev| row.source.set(event_target_value(&ev))/>
                                        }.into_any(),
                                    }}
                                    <input class="input mono" placeholder="/data" prop:value=move || row.target.get() on:input=move |ev| row.target.set(event_target_value(&ev))/>
                                    <label class="row-check" title="Read-only"><input type="checkbox" prop:checked=move || row.read_only.get() on:change=move |ev| row.read_only.set(event_target_checked(&ev))/></label>
                                    <button class="btn ghost icon-only sm" title="Remove" on:click=move |_| mounts.update(|m| m.retain(|r| r.id != row.id))><Icon name="x" size=14/></button>
                                </div>
                            </For>
                        </div>
                    </div>

                    <div class="sect">
                        <div class="sect-head">
                            <span class="field-label">"Environment variables"</span>
                            <button class="btn ghost sm" on:click=move |_| envs.update(|e| e.push(EnvRow::new()))><Icon name="plus" size=14/>"Add variable"</button>
                        </div>
                        {move || envs.with(|e| e.is_empty()).then(|| view! { <div class="sect-empty">"Set variables the image reads when it starts."</div> })}
                        {move || (!envs.with(|e| e.is_empty())).then(|| view! {
                            <div class="row-grid env row-head"><span>"Name"</span><span>"Value"</span><span></span></div>
                        })}
                        <div class="rows">
                            <For each=move || envs.get() key=|r| r.id let:row>
                                <div class="row-grid env">
                                    <input class="input mono" placeholder="NAME" prop:value=move || row.name.get() on:input=move |ev| row.name.set(event_target_value(&ev))/>
                                    <input class="input mono" placeholder="value" prop:value=move || row.value.get() on:input=move |ev| row.value.set(event_target_value(&ev))/>
                                    <button class="btn ghost icon-only sm" title="Remove" on:click=move |_| envs.update(|e| e.retain(|r| r.id != row.id))><Icon name="x" size=14/></button>
                                </div>
                            </For>
                        </div>
                    </div>

                    <div class="form-grid">
                        <div class="field">
                            <label class="field-label">"Network"</label>
                            <select class="input" prop:value=move || network.get() on:change=move |ev| network.set(event_target_value(&ev))>
                                <option value="">"bridge (default)"</option>
                                {move || networks.get().into_iter().map(|n| {
                                    let chosen = n.clone();
                                    view! { <option value=n.clone() prop:selected=move || network.get() == chosen>{n.clone()}</option> }
                                }).collect_view()}
                                <option value="host">"host · share this machine's network"</option>
                                <option value="none">"none · no network"</option>
                            </select>
                        </div>
                        <div class="field">
                            <label class="field-label">"Restart policy"</label>
                            <select class="input" prop:value=move || restart.get() on:change=move |ev| restart.set(event_target_value(&ev))>
                                <option value="">"No"</option>
                                <option value="always">"Always"</option>
                                <option value="unless-stopped">"Unless stopped"</option>
                                <option value="on-failure">"On failure"</option>
                            </select>
                        </div>
                    </div>

                    <div class="check-row">
                        {(!editing).then(|| view! {
                            <label class="check"><input type="checkbox" prop:checked=move || start.get() on:change=move |ev| start.set(event_target_checked(&ev))/><span><strong>"Start it"</strong>" right after creating it"</span></label>
                        })}
                        <label class="check"><input type="checkbox" prop:checked=move || interactive.get() on:change=move |ev| interactive.set(event_target_checked(&ev))/><span><strong>"Keep a terminal open"</strong>" · lets shells such as sh or bash stay running"</span></label>
                        <label class="check"><input type="checkbox" disabled=editing prop:checked=move || auto_remove.get() on:change=move |ev| auto_remove.set(event_target_checked(&ev))/><span><strong>"Remove it when it stops"</strong>" · like docker run --rm"</span></label>
                    </div>

                    <button class="more-toggle" class:open=move || more.get() on:click=move |_| more.update(|m| *m = !*m)>
                        {move || view! { <Icon name=if more.get() { "chevron-down" } else { "chevron-right" } size=15/> }}
                        "More options"
                        <span class="faint">"entrypoint, working directory, user, limits, labels, GPU"</span>
                    </button>
                    {move || more.get().then(|| view! {
                        <div class="more-box">
                            <div class="form-grid">
                                <div class="field">
                                    <label class="field-label">"Entrypoint"</label>
                                    <input class="input mono" placeholder="the image's own entrypoint" prop:value=move || entrypoint.get() on:input=move |ev| entrypoint.set(event_target_value(&ev))/>
                                </div>
                                <div class="field">
                                    <label class="field-label">"Working directory"</label>
                                    <input class="input mono" placeholder="/app" prop:value=move || working_dir.get() on:input=move |ev| working_dir.set(event_target_value(&ev))/>
                                </div>
                                <div class="field">
                                    <label class="field-label">"User"</label>
                                    <input class="input mono" placeholder="1000:1000 or www-data" prop:value=move || user.get() on:input=move |ev| user.set(event_target_value(&ev))/>
                                </div>
                                <div class="field">
                                    <label class="field-label">"Memory limit (MB) and CPUs"</label>
                                    <div class="pair">
                                        <input class="input mono" placeholder="no limit" prop:value=move || memory.get() on:input=move |ev| memory.set(event_target_value(&ev))/>
                                        <input class="input mono" placeholder="all CPUs" prop:value=move || cpus.get() on:input=move |ev| cpus.set(event_target_value(&ev))/>
                                    </div>
                                </div>
                            </div>
                            <div class="field">
                                <label class="field-label">"Labels (one key=value per line)"</label>
                                <textarea class="input area" rows="3" prop:value=move || labels.get() on:input=move |ev| labels.set(event_target_value(&ev))></textarea>
                            </div>
                            <div class="check-row">
                                <label class="check"><input type="checkbox" prop:checked=move || pull_always.get() on:change=move |ev| pull_always.set(event_target_checked(&ev))/><span><strong>"Pull the newest image first"</strong>" · even when a copy is on this machine"</span></label>
                            </div>
                            <crate::pages::gpu::GpuPicker value=gpus disabled=Signal::derive(move || gpu_locked)/>
                            {gpu_locked.then(|| view! { <p class="muted">"Custom device settings will be preserved."</p> })}
                        </div>
                    })}

                </div>
                <div class="modal-status">
                    {pull_block}
                    {move || error.get().map(|e| view! { <div class="form-error">{e}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || busy.get() on:click=submit>
                        {move || if busy.get() { if pulling() { "Pulling image…" } else if editing { "Applying…" } else { "Creating…" } } else if editing { "Preview changes" } else if duplicate { "Review duplicate" } else if start.get() { "Create and start" } else { "Create" }}
                    </button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn CreateVolumeDialog(target: VolumeTarget) -> impl IntoView {
    let store = expect_context::<Store>();
    let name = text_signal();
    let driver = text_signal();
    let options = text_signal();
    let labels = text_signal();
    let more = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let name_field = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(field) = name_field.get() {
            let _ = field.focus();
        }
    });

    let close = move || store.volume_create.set(None);
    let submit = move |_| {
        let request = VolumeCreate {
            name: name.get_untracked().trim().to_string(),
            driver: driver.get_untracked().trim().to_string(),
            labels: parse_labels(&labels.get_untracked()),
            options: parse_labels(&options.get_untracked()),
        };
        if let Err(e) = request.validate() {
            error.set(Some(e));
            return;
        }
        busy.set(true);
        error.set(None);
        let on_created = target.on_created;
        leptos::task::spawn_local(async move {
            match api::create_volume(&request).await {
                Ok(created) => {
                    store.toast(ToastKind::Ok, format!("Volume {} created", display_name(&created)));
                    if !busy.is_disposed() {
                        store.volume_create.set(None);
                        if let Some(callback) = on_created {
                            callback.run(created);
                        }
                    }
                    store.reload();
                }
                Err(e) if busy.is_disposed() => store.toast(ToastKind::Bad, e),
                Err(e) => {
                    error.set(Some(e));
                    busy.set(false);
                }
            }
        });
    };

    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid narrow" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>"New volume"</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                </div>
                <div class="modal-body pad">
                    <div class="field">
                        <label class="field-label">"Name (optional)"</label>
                        <input class="input" placeholder="my-data" node_ref=name_field prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev))/>
                        <p class="field-hint">"A volume keeps its data when the container that uses it is deleted. Leave the name empty and the engine picks one."</p>
                    </div>
                    <button class="more-toggle" class:open=move || more.get() on:click=move |_| more.update(|m| *m = !*m)>
                        {move || view! { <Icon name=if more.get() { "chevron-down" } else { "chevron-right" } size=15/> }}
                        "More options"
                        <span class="faint">"driver, driver options, labels"</span>
                    </button>
                    {move || more.get().then(|| view! {
                        <div class="more-box">
                            <div class="field">
                                <label class="field-label">"Driver"</label>
                                <input class="input mono" placeholder="local" prop:value=move || driver.get() on:input=move |ev| driver.set(event_target_value(&ev))/>
                            </div>
                            <div class="field">
                                <label class="field-label">"Driver options (one key=value per line)"</label>
                                <textarea class="input area" rows="3" placeholder="type=nfs" prop:value=move || options.get() on:input=move |ev| options.set(event_target_value(&ev))></textarea>
                            </div>
                            <div class="field">
                                <label class="field-label">"Labels (one key=value per line)"</label>
                                <textarea class="input area" rows="3" prop:value=move || labels.get() on:input=move |ev| labels.set(event_target_value(&ev))></textarea>
                            </div>
                        </div>
                    })}
                    {move || error.get().map(|e| view! { <div class="form-error">{e}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || busy.get() on:click=submit>{move || if busy.get() { "Creating…" } else { "Create volume" }}</button>
                </div>
            </div>
        </div>
    }
}
