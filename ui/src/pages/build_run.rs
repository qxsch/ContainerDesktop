//! Running image builds: the New build dialog, the live view of running builds and the history of earlier ones.

use crate::api;
use crate::components::*;
use crate::data;
use crate::fmt;
use crate::pages::ops::{build_steps, op_icon, OperationPanel};
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static ROW_ID: AtomicU64 = AtomicU64::new(1);
const PLATFORMS: [&str; 4] = ["linux/amd64", "linux/arm64", "linux/arm/v7", "linux/386"];

#[derive(Clone, Copy)]
struct ArgRow {
    id: u64,
    key: RwSignal<String>,
    value: RwSignal<String>,
    /// The Dockerfile's default; such a row only overrides it when given a value.
    default: Option<RwSignal<String>>,
}

impl ArgRow {
    fn new(key: &str, value: &str, default: Option<&str>) -> Self {
        ArgRow {
            id: ROW_ID.fetch_add(1, Ordering::Relaxed),
            key: RwSignal::new(key.to_string()),
            value: RwSignal::new(value.to_string()),
            default: default.map(|d| RwSignal::new(d.to_string())),
        }
    }
}

fn folder_name(path: &str) -> String {
    path.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next().unwrap_or_default().to_string()
}

/// An image name from a folder name: lowercase letters, digits, dots, dashes and underscores.
pub fn tag_for_folder(path: &str) -> String {
    let name: String = folder_name(path).to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).collect();
    let name = name.trim_matches(['-', '_', '.']);
    if name.is_empty() { String::new() } else { format!("{name}:latest") }
}

pub fn split_tags(text: &str) -> Vec<String> {
    text.split([',', ' ', '\n', ';']).map(str::trim).filter(|t| !t.is_empty()).map(str::to_string).collect()
}

fn quote(s: &str) -> String {
    if s.is_empty() || s.contains([' ', '"', '&', '|', '<', '>']) { format!("\"{}\"", s.replace('"', "\\\"")) } else { s.to_string() }
}

/// The equivalent command line, to copy into a terminal or a CI script.
pub fn build_cli(spec: &BuildSpec) -> String {
    let mut parts = vec!["docker buildx build".to_string()];
    if !spec.builder.is_empty() {
        parts.push(format!("--builder {}", quote(&spec.builder)));
    }
    if !spec.dockerfile.trim().is_empty() && spec.dockerfile.trim() != "Dockerfile" {
        parts.push(format!("-f {}", quote(spec.dockerfile.trim())));
    }
    parts.extend(spec.tags.iter().map(|t| format!("-t {}", quote(t))));
    parts.extend(spec.build_args.iter().map(|a| format!("--build-arg {}", quote(&format!("{}={}", a.key, a.value)))));
    if !spec.target.is_empty() {
        parts.push(format!("--target {}", quote(&spec.target)));
    }
    if !spec.platforms.is_empty() {
        parts.push(format!("--platform {}", spec.platforms.join(",")));
    }
    if spec.no_cache {
        parts.push("--no-cache".into());
    }
    if spec.pull {
        parts.push("--pull".into());
    }
    if spec.platforms.len() <= 1 {
        parts.push("--load".into());
    }
    parts.push(quote(&spec.context));
    parts.join(" ")
}

fn subject(spec: &BuildSpec) -> String {
    spec.tags.first().cloned().unwrap_or_else(|| folder_name(&spec.context))
}

pub fn start_build(store: Store, spec: BuildSpec, error: Option<RwSignal<Option<String>>>) {
    leptos::task::spawn_local(async move {
        match api::build_start(&spec).await {
            Ok(id) => {
                data::track(store, id, OpKind::Build, &subject(&spec), "Build");
                store.build_dialog.set(None);
                if store.page.get_untracked() != Page::Builds {
                    store.go(Page::Builds);
                }
            }
            Err(e) => match error {
                Some(slot) => slot.set(Some(e)),
                None => store.toast(ToastKind::Bad, e),
            },
        }
    });
}

#[component]
pub fn BuildDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    move || store.build_dialog.get().map(|spec| view! { <BuildForm spec=spec/> })
}

#[component]
fn BuildForm(spec: BuildSpec) -> impl IntoView {
    let store = expect_context::<Store>();
    let context = RwSignal::new(spec.context.clone());
    let dockerfile = RwSignal::new(spec.dockerfile.clone());
    let tags = RwSignal::new(spec.tags.join(", "));
    let target = RwSignal::new(spec.target.clone());
    let args: RwSignal<Vec<ArgRow>> = RwSignal::new(spec.build_args.iter().map(|a| ArgRow::new(&a.key, &a.value, None)).collect());
    let platforms: RwSignal<Vec<String>> = RwSignal::new(spec.platforms.clone());
    let builder = RwSignal::new(spec.builder.clone());
    let no_cache = RwSignal::new(spec.no_cache);
    let pull = RwSignal::new(spec.pull);
    let info: RwSignal<Option<DockerfileInfo>> = RwSignal::new(None);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    let starting = RwSignal::new(false);
    let generation = StoredValue::new(0u64);
    let close = move || store.build_dialog.set(None);

    let current_spec = move || BuildSpec {
        context: context.get_untracked().trim().trim_matches('"').to_string(),
        dockerfile: dockerfile.get_untracked().trim().trim_matches('"').to_string(),
        tags: split_tags(&tags.get_untracked()),
        build_args: args
            .get_untracked()
            .iter()
            .filter(|r| !r.key.get_untracked().trim().is_empty())
            .filter(|r| r.default.is_none() || !r.value.get_untracked().is_empty())
            .map(|r| KeyValue { key: r.key.get_untracked().trim().to_string(), value: r.value.get_untracked() })
            .collect(),
        target: target.get_untracked(),
        platforms: platforms.get_untracked(),
        no_cache: no_cache.get_untracked(),
        pull: pull.get_untracked(),
        builder: builder.get_untracked(),
    };

    // Reads the Dockerfile a moment after the paths stop changing, for its stages and arguments.
    Effect::new(move |_| {
        let (ctx, file) = (context.get(), dockerfile.get());
        let token = generation.get_value() + 1;
        generation.set_value(token);
        if ctx.trim().is_empty() {
            info.set(None);
            return;
        }
        set_timeout(
            move || {
                if generation.get_value() != token {
                    return;
                }
                let spec = BuildSpec { context: ctx.trim().trim_matches('"').to_string(), dockerfile: file.trim().trim_matches('"').to_string(), ..Default::default() };
                leptos::task::spawn_local(async move {
                    let Ok(found) = api::dockerfile_info(&spec).await else { return };
                    if generation.get_value() != token {
                        return;
                    }
                    let known: HashSet<String> = args.get_untracked().iter().map(|r| r.key.get_untracked()).collect();
                    let new_rows: Vec<ArgRow> = found.args.iter().filter(|a| !known.contains(&a.key)).map(|a| ArgRow::new(&a.key, "", Some(&a.value))).collect();
                    if !new_rows.is_empty() {
                        args.update(|rows| rows.extend(new_rows));
                    }
                    if !target.get_untracked().is_empty() && !found.stages.contains(&target.get_untracked()) {
                        target.set(String::new());
                    }
                    info.set(Some(found));
                });
            },
            Duration::from_millis(300),
        );
    });

    let browse_context = move |_| {
        leptos::task::spawn_local(async move {
            let start = context.get_untracked();
            match api::pick_path(true, "Choose the folder to build", (!start.is_empty()).then_some(start.as_str()), &[]).await {
                Ok(Some(path)) => {
                    // Arguments of another project's Dockerfile do not apply.
                    args.update(|rows| rows.retain(|r| r.default.is_none()));
                    if tags.with_untracked(|t| t.trim().is_empty()) {
                        tags.set(tag_for_folder(&path));
                    }
                    context.set(path);
                }
                Ok(None) => {}
                Err(e) => error.set(Some(e)),
            }
        });
    };
    let browse_file = move |_| {
        leptos::task::spawn_local(async move {
            let start = context.get_untracked();
            let filters = [("Dockerfiles", "Dockerfile;Dockerfile.*;*.Dockerfile;*.dockerfile;Containerfile"), ("All files", "*.*")];
            match api::pick_path(false, "Choose the Dockerfile", (!start.is_empty()).then_some(start.as_str()), &filters).await {
                Ok(Some(path)) => {
                    let ctx = context.get_untracked();
                    let prefix = format!("{}\\", ctx.trim_end_matches('\\'));
                    dockerfile.set(path.strip_prefix(&prefix).map(str::to_string).unwrap_or(path));
                }
                Ok(None) => {}
                Err(e) => error.set(Some(e)),
            }
        });
    };

    let available_platforms = move || {
        let mut list: Vec<String> = store.builders.with(|b| {
            b.as_ref()
                .and_then(|r| r.builders.iter().find(|b| if builder.get().is_empty() { b.current } else { b.name == builder.get() }))
                .and_then(|b| b.nodes.first())
                .map(|n| n.platforms.iter().filter(|p| p.matches('/').count() == 1 || p.as_str() == "linux/arm/v7").cloned().collect())
                .unwrap_or_default()
        });
        for p in PLATFORMS {
            if !list.iter().any(|l| l == p) && (list.is_empty() || p == "linux/amd64") {
                list.push(p.to_string());
            }
        }
        for p in platforms.get() {
            if !list.contains(&p) {
                list.push(p);
            }
        }
        list.truncate(8);
        list
    };
    let builders = move || store.builders.with(|b| b.as_ref().map(|r| r.builders.iter().filter(|b| !b.driver.is_empty()).map(|b| (b.name.clone(), b.driver.clone(), b.current)).collect::<Vec<_>>()).unwrap_or_default());
    let ready = move || !starting.get() && !context.with(|c| c.trim().is_empty()) && info.with(|i| i.as_ref().is_none_or(|i| i.exists));

    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal wide build-dialog" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>"New build"</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                </div>
                <div class="modal-body pad">
                    <div class="form-grid">
                        <div class="field span-2">
                            <label class="field-label">"Build context"</label>
                            <div class="path-pick">
                                <input class="input mono" placeholder=crate::platform::example_folder() prop:value=move || context.get() on:input=move |ev| context.set(event_target_value(&ev))/>
                                <button class="btn" on:click=browse_context><Icon name="folder" size=15/>"Browse"</button>
                            </div>
                        </div>
                        <div class="field span-2">
                            <label class="field-label field-label-row">
                                <span>"Dockerfile"</span>
                                {move || info.get().map(|i| if i.exists {
                                    let mut parts = Vec::new();
                                    if !i.stages.is_empty() { parts.push(fmt::count(i.stages.len() as u64, "stage")); }
                                    if !i.args.is_empty() { parts.push(fmt::count(i.args.len() as u64, "build argument")); }
                                    view! { <span class="badge ok"><Icon name="check" size=11/>{if parts.is_empty() { " Found".to_string() } else { format!(" {}", parts.join(" · ")) }}</span> }.into_any()
                                } else {
                                    view! { <span class="badge bad" title=i.path.clone()>"Not found"</span> }.into_any()
                                })}
                            </label>
                            <div class="path-pick">
                                <input class="input mono" placeholder="Dockerfile" prop:value=move || dockerfile.get() on:input=move |ev| dockerfile.set(event_target_value(&ev))/>
                                <button class="btn icon-only" title="Browse" on:click=browse_file><Icon name="file" size=15/></button>
                            </div>
                        </div>
                        <div class="field">
                            <label class="field-label">"Image tags"</label>
                            <input class="input mono" placeholder="myapp:latest, myapp:1.2" prop:value=move || tags.get() on:input=move |ev| tags.set(event_target_value(&ev))/>
                        </div>
                        <div class="field">
                            <label class="field-label">"Target stage"</label>
                            <select class="input" prop:value=move || target.get() on:change=move |ev| target.set(event_target_value(&ev))>
                                <option value="">"Last stage"</option>
                                {move || info.get().map(|i| i.stages).unwrap_or_default().into_iter().map(|s| {
                                    let selected = s.clone();
                                    view! { <option value=s.clone() prop:selected=move || target.get() == selected>{s.clone()}</option> }
                                }).collect_view()}
                            </select>
                        </div>
                    </div>

                    <div class="sect">
                        <div class="sect-head">
                            <span class="field-label">"Build arguments"</span>
                            <button class="btn ghost sm" on:click=move |_| args.update(|a| a.push(ArgRow::new("", "", None)))><Icon name="plus" size=14/>"Add argument"</button>
                        </div>
                        {move || args.with(|a| a.is_empty()).then(|| view! { <div class="sect-empty">"ARG instructions of the Dockerfile show up here with their defaults."</div> })}
                        <div class="rows">
                            <For each=move || args.get() key=|r| r.id let:row>
                                <div class="row-grid env">
                                    <input class="input mono" placeholder="NAME" readonly=row.default.is_some() prop:value=move || row.key.get() on:input=move |ev| row.key.set(event_target_value(&ev))/>
                                    <input class="input mono" placeholder=move || row.default.map(|d| { let d = d.get(); if d.is_empty() { "no default".to_string() } else { format!("default: {d}") } }).unwrap_or_else(|| "value".to_string())
                                        prop:value=move || row.value.get() on:input=move |ev| row.value.set(event_target_value(&ev))/>
                                    <button class="btn ghost icon-only sm" title="Remove" on:click=move |_| args.update(|a| a.retain(|r| r.id != row.id))><Icon name="x" size=14/></button>
                                </div>
                            </For>
                        </div>
                    </div>

                    <div class="form-grid">
                        <div class="field">
                            <label class="field-label">"Platforms"</label>
                            <div class="chip-toggles">
                                {move || available_platforms().into_iter().map(|p| {
                                    let (on, toggle) = (p.clone(), p.clone());
                                    view! {
                                        <button class="chip-toggle" class:on=move || platforms.with(|l| l.contains(&on)) on:click=move |_| platforms.update(|l| {
                                            if let Some(i) = l.iter().position(|x| *x == toggle) { l.remove(i); } else { l.push(toggle.clone()); }
                                        })>{p.clone()}</button>
                                    }
                                }).collect_view()}
                            </div>
                            <div class="field-hint">{move || match platforms.with(|p| p.len()) {
                                0 => "None picked: the builder's own platform.".to_string(),
                                1 => "The image is loaded into the engine.".to_string(),
                                _ => "Several platforms stay in the build cache; push them to a registry to use them.".to_string(),
                            }}</div>
                        </div>
                        <div class="field">
                            <label class="field-label">"Builder"</label>
                            <select class="input" prop:value=move || builder.get() on:change=move |ev| builder.set(event_target_value(&ev))>
                                <option value="">"Current builder"</option>
                                {move || builders().into_iter().map(|(name, driver, current)| {
                                    let selected = name.clone();
                                    view! { <option value=name.clone() prop:selected=move || builder.get() == selected>{format!("{name} · {driver}{}", if current { " · current" } else { "" })}</option> }
                                }).collect_view()}
                            </select>
                        </div>
                    </div>
                    <div class="check-row">
                        <label class="check"><input type="checkbox" prop:checked=move || no_cache.get() on:change=move |ev| no_cache.set(event_target_checked(&ev))/><span><strong>"Ignore the cache"</strong>" · run every step again"</span></label>
                        <label class="check"><input type="checkbox" prop:checked=move || pull.get() on:change=move |ev| pull.set(event_target_checked(&ev))/><span><strong>"Pull base images"</strong>" · even when a copy is on this machine"</span></label>
                    </div>
                </div>
                <div class="modal-status">{move || error.get().map(|e| view! { <div class="form-error">{e}</div> })}</div>
                <div class="modal-actions pad">
                    <button class="btn ghost" title="Copy the docker buildx command" on:click=move |_| { api::copy_text(&build_cli(&current_spec())); store.toast(ToastKind::Info, "Command copied"); }><Icon name="copy" size=15/>"Copy command"</button>
                    <span class="spacer"></span>
                    <button class="btn" on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || !ready() on:click=move |_| {
                        starting.set(true);
                        error.set(None);
                        start_build(store, current_spec(), Some(error));
                        set_timeout(move || starting.set(false), Duration::from_millis(800));
                    }><Icon name="hammer" size=15/>"Start build"</button>
                </div>
            </div>
        </div>
    }
}

// ---------- Live builds and history ----------

fn record_status(r: &BuildRecord) -> OperationResult {
    OperationResult { success: r.status == "succeeded", cancelled: r.status == "cancelled", error: r.error.clone(), duration_ms: r.duration_ms }
}

fn record_row(store: Store, r: BuildRecord, open: RwSignal<Option<String>>) -> impl IntoView {
    let id = r.id.clone();
    let (toggle, is_open, is_open2) = (id.clone(), id.clone(), id.clone());
    let running = r.status == "running";
    let shown = move || open.with(|o| o.as_deref() == Some(is_open.as_str()));
    let name = r.spec.tags.first().cloned().unwrap_or_else(|| "untagged".to_string());
    let more = r.spec.tags.len().saturating_sub(1);
    let (rebuild, copy, remove_id) = (r.spec.clone(), r.spec.clone(), id.clone());
    let progress = build_progress(&r.log);
    let log = r.log.join("\n");
    let digest = r.digest.clone();
    let error = r.error.clone();
    let raw = RwSignal::new(false);
    view! {
        <tr class="row clickable" tabindex="0" class:open=shown on:click=move |_| open.update(|o| *o = if o.as_deref() == Some(toggle.as_str()) { None } else { Some(toggle.clone()) })>
            <td>
                <div class="build-name">
                    <span class="build-state">{if running { view! { <span class="op-big working"></span> }.into_any() } else { op_icon(Some(&record_status(&r))) }}</span>
                    <div>
                        <div class="cell-main"><strong class="mono">{name}</strong>{(more > 0).then(|| view! { <span class="badge">{format!("+{more}")}</span> })}{(!r.spec.target.is_empty()).then(|| view! { <span class="badge info">{r.spec.target.clone()}</span> })}</div>
                        <div class="faint mono ellipsis" title=r.spec.context.clone()>{r.spec.context.clone()}</div>
                    </div>
                </div>
            </td>
            <td class="faint">{fmt::ago_unix(r.started)}</td>
            <td class="num">{if running { "—".to_string() } else { fmt::duration_ms(r.duration_ms) }}</td>
            <td class="num faint">{if r.steps == 0 { "—".to_string() } else if r.cached > 0 { format!("{} · {} cached", r.steps, r.cached) } else { r.steps.to_string() }}</td>
            <td>
                <span class="row-actions pinned">
                    <button class="btn ghost icon-only sm" title="Build again" on:click=move |ev| { ev.stop_propagation(); store.build_dialog.set(Some(rebuild.clone())); }><Icon name="restart" size=15/></button>
                    <button class="btn ghost icon-only sm" title="Copy the docker buildx command" on:click=move |ev| { ev.stop_propagation(); api::copy_text(&build_cli(&copy)); store.toast(ToastKind::Info, "Command copied"); }><Icon name="copy" size=15/></button>
                    <button class="btn ghost icon-only sm" title="Remove from history" disabled=running on:click=move |ev| {
                        ev.stop_propagation();
                        let id = remove_id.clone();
                        store.run(async move { api::build_history_remove(Some(&id)).await.map(|_| String::new()) });
                    }><Icon name="trash" size=15/></button>
                </span>
            </td>
        </tr>
        {move || open.with(|o| o.as_deref() == Some(is_open2.as_str())).then(|| {
            let (progress, log, digest, error) = (progress.clone(), log.clone(), digest.clone(), error.clone());
            view! {
                <tr class="detail-row"><td colspan="5">
                    <div class="build-detail">
                        <div class="row-between">
                            <span class="faint">{if digest.is_empty() { String::new() } else { format!("Image {}", &digest[..digest.len().min(19)]) }}</span>
                            <div class="seg">
                                <button class:on=move || !raw.get() on:click=move |_| raw.set(false)>"Steps"</button>
                                <button class:on=move || raw.get() on:click=move |_| raw.set(true)>"Output"</button>
                            </div>
                        </div>
                        {(!error.is_empty()).then(|| view! { <div class="op-error"><Icon name="alert" size=15/><span>{error.clone()}</span></div> })}
                        {move || if raw.get() {
                            view! { <pre class="op-raw">{log.clone()}</pre> }.into_any()
                        } else {
                            build_steps(Signal::stored(progress.clone()), Signal::stored(false)).into_any()
                        }}
                    </div>
                </td></tr>
            }
        })}
    }
}

/// Running builds, live, and the history below them.
pub fn builds_section(store: Store) -> impl IntoView {
    let open: RwSignal<Option<String>> = RwSignal::new(None);
    // Preferred and minimum widths: image (also takes any spare room), started, duration, steps, actions.
    let cols = ColumnSizes::new(&[(360.0, 200.0), (130.0, 100.0), (110.0, 86.0), (150.0, 100.0), (132.0, 132.0)]);
    let table_class = move || format!("{} builds-table", (cols.table_class())());
    let live = move || store.ops.with(|ops| ops.iter().filter(|o| o.kind == OpKind::Build && !o.dismissed.get()).cloned().collect::<Vec<_>>());
    let clear = move |_| {
        store.confirm("Clear the build history?", "The list of earlier builds and their output is removed. Images and the build cache stay.", "Clear history", true, move || {
            store.run(async { api::build_history_remove(None).await.map(|_| "Build history cleared".to_string()) });
        });
    };
    view! {
        <div class="section-title row-between">
            <span>"Builds"</span>
            <span style="display:inline-flex;gap:8px">
                {move || store.builds.with(|b| b.as_ref().is_some_and(|b| !b.is_empty())).then(|| view! { <button class="btn ghost sm" on:click=clear><Icon name="trash" size=14/>"Clear history"</button> })}
            </span>
        </div>
        <div class="op-stack">
            {move || live().into_iter().map(|op| view! { <OperationPanel op=op dismissable=true/> }).collect_view()}
        </div>
        {move || {
            let shown: HashSet<String> = live().into_iter().map(|o| o.id).collect();
            match store.builds.get() {
                None => view! { <div class="card">{skeleton_rows(3)}</div> }.into_any(),
                Some(list) => {
                    let list: Vec<BuildRecord> = list.into_iter().filter(|r| !shown.contains(&r.id)).collect();
                    if list.is_empty() && shown.is_empty() {
                        view! {
                            <div class="card build-empty">
                                <span class="compose-avatar"><Icon name="hammer" size=22/></span>
                                <div>
                                    <strong>"Build an image from a Dockerfile"</strong>
                                    <p class="muted">"Pick a folder, and Container Desktop reads its Dockerfile for stages and build arguments, then shows every step live with cache hits and timings."</p>
                                </div>
                                <button class="btn primary" on:click=move |_| store.build_dialog.set(Some(BuildSpec::default()))><Icon name="hammer" size=15/>"New build"</button>
                            </div>
                        }.into_any()
                    } else if list.is_empty() {
                        ().into_any()
                    } else {
                        view! {
                            <div class="table-wrap" node_ref=cols.wrap()>
                                <table class=table_class style=cols.table_style()>
                                    {cols.colgroup()}
                                    <thead><tr>
                                        <th>"Image"{cols.handle(0)}</th>
                                        <th>"Started"{cols.handle(1)}</th>
                                        <th>"Duration"{cols.handle(2)}</th>
                                        <th>"Steps"{cols.handle(3)}</th>
                                        <th class="right">"Actions"</th>
                                    </tr></thead>
                                    <tbody>{list.into_iter().map(|r| record_row(store, r, open)).collect_view()}</tbody>
                                </table>
                            </div>
                        }.into_any()
                    }
                }
            }
        }}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_and_commands_follow_the_form() {
        assert_eq!(tag_for_folder(r"C:\src\Shop Web\"), "shopweb:latest");
        assert_eq!(split_tags("web:dev, web:latest  ghcr.io/acme/web:1"), ["web:dev", "web:latest", "ghcr.io/acme/web:1"]);
        let spec = BuildSpec {
            context: r"C:\src\my app".into(),
            dockerfile: "docker/Dockerfile.prod".into(),
            tags: vec!["web:dev".into()],
            build_args: vec![KeyValue { key: "NODE_ENV".into(), value: "production".into() }],
            target: "runtime".into(),
            no_cache: true,
            ..Default::default()
        };
        assert_eq!(
            build_cli(&spec),
            r#"docker buildx build -f docker/Dockerfile.prod -t web:dev --build-arg NODE_ENV=production --target runtime --no-cache --load "C:\src\my app""#
        );
    }
}
