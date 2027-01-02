//! File browser for containers, volumes and image layers: browse, preview, edit, upload, download.

use crate::api;
use crate::components::*;
use crate::editor::{Schema, YamlEditor, COMPOSE};
use crate::fmt;
use crate::store::*;
use base64::Engine as _;
use cd_models::*;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

const MAX_UPLOAD_BYTES: f64 = 96.0 * 1024.0 * 1024.0;
/// YAML files are edited in the YAML editor up to this many bytes, which is as much as it keeps up with.
const YAML_EDITOR_LIMIT: usize = 256 * 1024;

fn is_yaml(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.ends_with(".yaml") || name.ends_with(".yml")
}

/// The names that Docker Compose looks for, and the variants next to them: `compose.yaml`, `docker-compose.prod.yml`.
fn is_compose(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    is_yaml(&name) && (name.starts_with("compose.") || name.starts_with("docker-compose."))
}

fn parent_of(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => trimmed[..i].to_string(),
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" || dir.is_empty() {
        format!("/{name}")
    } else {
        format!("{}/{name}", dir.trim_end_matches('/'))
    }
}

fn base_name(path: &str) -> String {
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_string()
}

/// (label, absolute path) for every step from the root to `path`.
fn crumbs(path: &str) -> Vec<(String, String)> {
    let mut out = vec![("/".to_string(), "/".to_string())];
    let mut acc = String::new();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        acc.push('/');
        acc.push_str(part);
        out.push((part.to_string(), acc.clone()));
    }
    out
}

fn entry_icon(kind: FsKind) -> &'static str {
    match kind {
        FsKind::Dir => "folder",
        FsKind::Symlink => "link",
        _ => "file",
    }
}

fn change_badge(change: Option<FsChange>) -> Option<impl IntoView> {
    change.map(|c| match c {
        FsChange::Added => view! { <span class="badge ok">"added"</span> }.into_any(),
        FsChange::Modified => view! { <span class="badge warn">"modified"</span> }.into_any(),
        FsChange::Deleted => view! { <span class="badge bad">"deleted"</span> }.into_any(),
    })
}

fn size_text(entry: &FsEntry) -> String {
    if entry.kind == FsKind::Dir { "—".to_string() } else { fmt::bytes_si(entry.size as f64) }
}

fn file_details(f: &FsFile) -> String {
    let mut parts = vec![fmt::bytes_si(f.size as f64)];
    if !f.mode.is_empty() {
        parts.push(f.mode.clone());
    }
    if !f.owner.is_empty() {
        parts.push(f.owner.clone());
    }
    if f.mtime > 0 {
        parts.push(fmt::ago_unix(f.mtime));
    }
    parts.join(" · ")
}

#[component]
pub fn FileBrowser(
    /// What to browse. For images the layer comes from `layer`.
    base: FsTarget,
    #[prop(optional)] layer: Option<RwSignal<Option<u32>>>,
    #[prop(optional)] on_history: Option<Callback<String>>,
) -> impl IntoView {
    let store = expect_context::<Store>();
    let is_image = matches!(base, FsTarget::Image { .. });
    let scope = StoredValue::new(store.engine_scope());
    let active = move || scope.try_with_value(|source| store.engine_scope() == *source) == Some(true);
    let target = {
        let base = base.clone();
        Memo::new(move |_| match &base {
            FsTarget::Image { id, .. } => FsTarget::Image { id: id.clone(), layer: layer.and_then(|l| l.get()) },
            other => other.clone(),
        })
    };

    let path = RwSignal::new("/".to_string());
    let listing: RwSignal<Option<Result<FsListing, String>>> = RwSignal::new(None);
    let selected: RwSignal<Option<String>> = RwSignal::new(None);
    let file: RwSignal<Option<Result<FsFile, String>>> = RwSignal::new(None);
    let editing = RwSignal::new(false);
    let draft = RwSignal::new(String::new());
    let saving = RwSignal::new(false);
    let filter = RwSignal::new(String::new());
    let reload = RwSignal::new(0u32);
    let file_tick = RwSignal::new(0u32);
    let list_gen = StoredValue::new(0u64);
    let file_gen = StoredValue::new(0u64);
    let list_key = StoredValue::new(String::new());
    let upload_input = NodeRef::<leptos::html::Input>::new();

    Effect::new(move |_| {
        let t = target.get();
        let p = path.get();
        reload.track();
        let key = format!("{}|{p}", t.key());
        if list_key.get_value() != key {
            listing.set(None);
            list_key.set_value(key);
        }
        list_gen.update_value(|g| *g += 1);
        let generation = list_gen.get_value();
        leptos::task::spawn_local(async move {
            let result = api::fs_list(&t, &p).await;
            if list_gen.try_get_value() == Some(generation) {
                listing.set(Some(result));
            }
        });
    });

    Effect::new(move |_| {
        let t = target.get();
        file_tick.track();
        let Some(p) = selected.get() else {
            file.set(None);
            editing.set(false);
            return;
        };
        file.set(None);
        editing.set(false);
        file_gen.update_value(|g| *g += 1);
        let generation = file_gen.get_value();
        leptos::task::spawn_local(async move {
            let result = api::fs_read(&t, &p).await;
            if file_gen.try_get_value() == Some(generation) {
                file.set(Some(result));
            }
        });
    });

    if matches!(base, FsTarget::Volume { .. }) {
        let endpoint = store.engine_scope().1;
        on_cleanup(move || {
            leptos::task::spawn_local(async move {
                if let Err(e) = api::fs_close(&base, &endpoint).await {
                    store.toast(ToastKind::Bad, format!("Could not close the volume helper: {e}"));
                }
            });
        });
    }

    let navigate = move |p: String| {
        selected.set(None);
        filter.set(String::new());
        path.set(p);
    };
    let refresh = move || reload.update(|r| *r += 1);
    let caps = Memo::new(move |_| {
        listing.with(|l| match l {
            Some(Ok(l)) => (l.can_write, l.can_manage),
            _ => (false, false),
        })
    });

    let download = move |p: String| {
        let t = target.get_untracked();
        leptos::task::spawn_local(async move {
            match api::fs_download(&t, &p).await {
                Ok(saved) => {
                    store.toast(ToastKind::Ok, format!("Saved to {saved}"));
                    let _ = api::reveal_path(&saved).await;
                }
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        });
    };

    let mutate = move |work: std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>>>>| {
        leptos::task::spawn_local(async move {
            if !active() {
                return;
            }
            match work.await {
                Ok(msg) if !msg.is_empty() => store.toast(ToastKind::Ok, msg),
                Ok(_) => {}
                Err(e) => store.toast(ToastKind::Bad, e),
            }
            reload.try_update(|r| *r += 1);
        });
    };

    let new_folder = move |_| {
        let dir = path.get_untracked();
        store.prompt("New folder", "Folder name", "", "Create", move |name| {
            let Some(t) = target.try_get_untracked() else { return };
            let full = join(&dir, &name);
            mutate(Box::pin(async move { api::fs_mkdir(&t, &full).await.map(|_| String::new()) }));
        });
    };
    let new_file = move |_| {
        let dir = path.get_untracked();
        store.prompt("New file", "File name", "", "Create", move |name| {
            let Some(t) = target.try_get_untracked() else { return };
            let dir = dir.clone();
            leptos::task::spawn_local(async move {
                if !active() {
                    return;
                }
                match api::fs_upload(&t, &dir, &name, "").await {
                    Ok(()) => {
                        reload.try_update(|r| *r += 1);
                        selected.try_set(Some(join(&dir, &name)));
                    }
                    Err(e) => store.toast(ToastKind::Bad, e),
                }
            });
        });
    };
    let rename = move |entry_path: String| {
        let old_name = base_name(&entry_path);
        store.prompt("Rename", "New name", old_name, "Rename", move |name| {
            let Some(t) = target.try_get_untracked() else { return };
            let from = entry_path.clone();
            let to = join(&parent_of(&entry_path), &name);
            if selected.get_untracked().as_deref() == Some(from.as_str()) {
                selected.set(None);
            }
            mutate(Box::pin(async move { api::fs_rename(&t, &from, &to).await.map(|_| String::new()) }));
        });
    };
    let delete = move |entry: FsEntry| {
        let label = entry.name.clone();
        let is_dir = entry.kind == FsKind::Dir;
        store.confirm(
            format!("Delete {label}?"),
            if is_dir { "The folder and everything inside it is removed from the filesystem." } else { "The file is removed from the filesystem." },
            "Delete",
            true,
            move || {
                let Some(t) = target.try_get_untracked() else { return };
                let p = entry.path.clone();
                if selected.get_untracked().as_deref().map(|s| s.starts_with(&p)).unwrap_or(false) {
                    selected.set(None);
                }
                mutate(Box::pin(async move { api::fs_delete(&t, &p).await.map(|_| "Deleted".to_string()) }));
            },
        );
    };

    let upload_files = move |files: web_sys::FileList| {
        let t = target.get_untracked();
        let dir = path.get_untracked();
        leptos::task::spawn_local(async move {
            let mut sent = 0;
            for i in 0..files.length() {
                let Some(f) = files.get(i) else { continue };
                if f.size() > MAX_UPLOAD_BYTES {
                    store.toast(ToastKind::Bad, format!("{} is larger than 96 MB", f.name()));
                    continue;
                }
                let Ok(buffer) = wasm_bindgen_futures::JsFuture::from(f.array_buffer()).await else {
                    store.toast(ToastKind::Bad, format!("Could not read {}", f.name()));
                    continue;
                };
                if !active() {
                    store.toast(ToastKind::Info, "Upload stopped because the file browser closed or the engine changed.");
                    break;
                }
                let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
                let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
                match api::fs_upload(&t, &dir, &f.name(), &encoded).await {
                    Ok(()) => sent += 1,
                    Err(e) => store.toast(ToastKind::Bad, format!("{}: {e}", f.name())),
                }
            }
            if sent > 0 {
                store.toast(ToastKind::Ok, format!("Uploaded {}", fmt::count(sent, "file")));
            }
            reload.try_update(|r| *r += 1);
        });
    };

    let save = move || {
        let Some(p) = selected.get_untracked() else { return };
        let t = target.get_untracked();
        let text = draft.get_untracked();
        saving.set(true);
        leptos::task::spawn_local(async move {
            if !active() {
                saving.try_set(false);
                return;
            }
            match api::fs_write(&t, &p, &text).await {
                Ok(()) => {
                    store.toast(ToastKind::Ok, "Saved");
                    file_tick.try_update(|n| *n += 1);
                    reload.try_update(|r| *r += 1);
                }
                Err(e) => store.toast(ToastKind::Bad, e),
            }
            saving.try_set(false);
        });
    };

    let rows = move || {
        listing.with(|l| match l {
            Some(Ok(l)) => {
                let q = filter.get().to_lowercase();
                l.entries.iter().filter(|e| q.is_empty() || e.name.to_lowercase().contains(&q)).cloned().collect::<Vec<_>>()
            }
            _ => Vec::new(),
        })
    };

    let list_view = move || match listing.get() {
        None => {
            let slow = is_image;
            view! {
                <div class="fb-loading">
                    {skeleton_rows(6)}
                    {slow.then(|| view! { <p class="faint" style="padding:0 18px">"Reading the image layers… the first look at an image can take a few seconds."</p> })}
                </div>
            }
            .into_any()
        }
        Some(Err(e)) => view! {
            <div class="fb-loading">
                {empty_state("alert", "Cannot open this folder", e)}
                <div style="text-align:center"><button class="btn" on:click=move |_| navigate("/".to_string())>"Go to /"</button></div>
            </div>
        }
        .into_any(),
        Some(Ok(l)) => {
            let current = l.path.clone();
            let at_root = current == "/";
            let up_target = parent_of(&current);
            let notices = view! {
                {l.notice.clone().map(|n| view! { <div class="fb-notice info"><Icon name="info" size=15/>{n}</div> })}
                {l.truncated.then(|| view! { <div class="fb-notice warn"><Icon name="alert" size=15/>"This folder is very large, only the first entries are listed."</div> })}
            };
            view! {
                {notices}
                <table class="table fb-table">
                    <thead><tr><th>"Name"</th><th class="right">"Size"</th><th class="fb-col-time">"Modified"</th><th class="fb-col-mode">"Mode"</th><th class="right"></th></tr></thead>
                    <tbody>
                        {(!at_root).then(|| view! {
                            <tr class="row clickable" tabindex="0" on:click=move |_| navigate(up_target.clone())>
                                <td colspan="5"><div class="cell-main"><Icon name="arrow-left" size=16/><span class="muted">"Up to "{parent_of(&current)}</span></div></td>
                            </tr>
                        })}
                        <For each=rows key=|e| format!("{}|{}|{}|{:?}", e.path, e.size, e.mtime, e.change) let:entry>
                            {
                                let e_open = entry.clone();
                                let e_del = entry.clone();
                                let path_sel = entry.path.clone();
                                let path_dl = entry.path.clone();
                                let path_ren = entry.path.clone();
                                let path_history = entry.path.clone();
                                let is_dir = entry.kind == FsKind::Dir;
                                let deleted = entry.change == Some(FsChange::Deleted);
                                let can_download = !deleted && (!is_image || !is_dir);
                                view! {
                                    <tr
                                        class="row clickable"
                                        tabindex="0"
                                        class:fb-selected=move || selected.get().as_deref() == Some(path_sel.as_str())
                                        class:fb-deleted=deleted
                                        on:click=move |_| {
                                            if e_open.kind == FsKind::Dir {
                                                navigate(e_open.path.clone());
                                            } else if e_open.change != Some(FsChange::Deleted) {
                                                selected.set(Some(e_open.path.clone()));
                                            }
                                        }
                                    >
                                        <td>
                                            <div class="cell-main">
                                                <Icon name=entry_icon(entry.kind) size=17/>
                                                <span class="names">
                                                    <strong>{entry.name.clone()}</strong>
                                                    {entry.link_target.clone().map(|t| view! { <span>"→ "{t}</span> })}
                                                </span>
                                                {change_badge(entry.change)}
                                            </div>
                                        </td>
                                        <td class="num right">{size_text(&entry)}</td>
                                        <td class="muted fb-col-time">{if entry.mtime > 0 { fmt::ago_unix(entry.mtime) } else { "—".to_string() }}</td>
                                        <td class="mono fb-col-mode" style="font-size:11.5px">{entry.mode.clone()}<span class="faint">{if entry.owner.is_empty() { String::new() } else { format!(" · {}", entry.owner) }}</span></td>
                                        <td class="right" on:click=|ev| ev.stop_propagation()>
                                            <span class="row-actions">
                                                {on_history.filter(|_| !is_dir).map(|history| view! {
                                                    <button class="btn ghost icon-only sm" title="Show layer history and text changes" on:click=move |_| history.run(path_history.clone())><Icon name="history" size=14/></button>
                                                })}
                                                {can_download.then(|| view! {
                                                    <button class="btn ghost icon-only sm" title="Download" on:click=move |_| download(path_dl.clone())><Icon name="download" size=14/></button>
                                                })}
                                                {(caps.get().1 && !is_image).then(|| view! {
                                                    <button class="btn ghost icon-only sm" title="Rename" on:click=move |_| rename(path_ren.clone())><Icon name="edit" size=14/></button>
                                                    <button class="btn ghost icon-only sm" title="Delete" on:click=move |_| delete(e_del.clone())><Icon name="trash" size=14/></button>
                                                })}
                                            </span>
                                        </td>
                                    </tr>
                                }
                            }
                        </For>
                    </tbody>
                </table>
                {move || (rows().is_empty()).then(|| view! { <div class="faint" style="padding:22px;text-align:center">{if filter.get().is_empty() { "This folder is empty." } else { "Nothing matches the filter." }}</div> })}
            }
            .into_any()
        }
    };

    let preview = move || {
        selected.get().map(|sel| {
            let name = base_name(&sel);
            let (yaml, compose) = (is_yaml(&name), is_compose(&name));
            let sel_dl = sel.clone();
            let sel_copy = sel.clone();
            let body = move || match file.get() {
                None => skeleton_rows(7).into_any(),
                Some(Err(e)) => empty_state("alert", "Cannot open this file", e).into_any(),
                Some(Ok(f)) => match f.content {
                    FsContent::Text if editing.get() && yaml && draft.with_untracked(|d| d.len() <= YAML_EDITOR_LIMIT) => view! {
                        <div class="fb-yaml" on:keydown=move |ev: web_sys::KeyboardEvent| {
                            if (ev.ctrl_key() || ev.meta_key()) && ev.key().eq_ignore_ascii_case("s") {
                                ev.prevent_default();
                                save();
                            }
                        }>
                            {if compose {
                                view! {
                                    <YamlEditor value=draft on_change=move |text: String| draft.set(text)
                                        schema={&COMPOSE as &'static dyn Schema} label="File contents" rows=24/>
                                }.into_any()
                            } else {
                                view! { <YamlEditor value=draft on_change=move |text: String| draft.set(text) label="File contents" rows=24/> }.into_any()
                            }}
                        </div>
                    }
                    .into_any(),
                    FsContent::Text if editing.get() => view! {
                        <textarea
                            class="fb-editor"
                            spellcheck="false"
                            prop:value=move || draft.get()
                            on:input=move |ev| draft.set(event_target_value(&ev))
                            on:keydown=move |ev: web_sys::KeyboardEvent| {
                                if (ev.ctrl_key() || ev.meta_key()) && ev.key().eq_ignore_ascii_case("s") {
                                    ev.prevent_default();
                                    save();
                                }
                            }
                        ></textarea>
                    }
                    .into_any(),
                    FsContent::Text => view! {
                        {f.truncated.then(|| view! { <div class="fb-notice warn"><Icon name="alert" size=15/>"Only the beginning of this file is shown; editing is disabled."</div> })}
                        <pre class="fb-pre">{f.text.clone().unwrap_or_default()}</pre>
                    }
                    .into_any(),
                    FsContent::Image => view! {
                        <div class="fb-image"><img src=format!("data:{};base64,{}", f.mime.clone().unwrap_or_else(|| "image/png".to_string()), f.base64.clone().unwrap_or_default())/></div>
                    }
                    .into_any(),
                    FsContent::Binary => view! {
                        <div class="fb-notice info"><Icon name="info" size=15/>"Binary file — showing a hex dump of the first bytes."</div>
                        <pre class="fb-pre">{f.text.clone().unwrap_or_default()}</pre>
                    }
                    .into_any(),
                    FsContent::TooLarge => view! {
                        <div class="fb-too-large">
                            {empty_state("file", "Too large to open here", format!("{} — download it to look at it.", fmt::bytes_si(f.size as f64)))}
                        </div>
                    }
                    .into_any(),
                },
            };
            let editable = move || {
                file.with(|f| matches!(f, Some(Ok(f)) if f.can_write && f.content == FsContent::Text && !f.truncated))
            };
            let sel_for_edit = sel.clone();
            view! {
                <div class="fb-preview">
                    <div class="fb-preview-head">
                        <button class="btn ghost icon-only sm fb-back" title="Back to the list" on:click=move |_| selected.set(None)><Icon name="arrow-left" size=15/></button>
                        <div class="titles">
                            <strong class="mono" title=sel.clone()>{name}</strong>
                            <span class="faint">{move || file.with(|f| match f { Some(Ok(f)) => file_details(f), _ => String::new() })}</span>
                        </div>
                        <span class="fb-preview-actions">
                            {move || if editing.get() {
                                view! {
                                    <button class="btn sm primary" disabled=move || saving.get() on:click=move |_| save()><Icon name="save" size=14/>{move || if saving.get() { "Saving…" } else { "Save" }}</button>
                                    <button class="btn sm" on:click=move |_| editing.set(false)>"Cancel"</button>
                                }.into_any()
                            } else {
                                let sel_edit = sel_for_edit.clone();
                                view! {
                                    {move || editable().then(|| view! {
                                        <button class="btn sm" on:click=move |_| {
                                            let text = file.with_untracked(|f| match f { Some(Ok(f)) => f.text.clone().unwrap_or_default(), _ => String::new() });
                                            draft.set(text);
                                            editing.set(true);
                                        }><Icon name="edit" size=14/>"Edit"</button>
                                    })}
                                    <button class="btn sm ghost icon-only" title="Download" on:click={
                                        let p = sel_dl.clone();
                                        move |_| download(p.clone())
                                    }><Icon name="download" size=14/></button>
                                    <button class="btn sm ghost icon-only" title="Copy path" on:click={
                                        let p = sel_copy.clone();
                                        move |_| {
                                            api::copy_text(&p);
                                            store.toast(ToastKind::Info, "Path copied");
                                        }
                                    }><Icon name="copy" size=14/></button>
                                    <button class="btn sm ghost icon-only" title="Close preview" on:click=move |_| {
                                        let _ = &sel_edit;
                                        selected.set(None)
                                    }><Icon name="x" size=14/></button>
                                }.into_any()
                            }}
                        </span>
                    </div>
                    <div class="fb-preview-body">{body}</div>
                </div>
            }
        })
    };

    view! {
        <div class="fb">
            <div class="fb-bar">
                <div class="fb-crumbs">
                    {move || {
                        let p = path.get();
                        crumbs(&p)
                            .into_iter()
                            .enumerate()
                            .map(|(i, (label, target_path))| view! {
                                {(i > 1).then(|| view! { <span class="crumb-sep">"/"</span> })}
                                <button class="crumb" class:root=(i == 0) on:click=move |_| navigate(target_path.clone())>{if i == 0 { view! { <Icon name="folder" size=14/> }.into_any() } else { label.into_any() }}</button>
                            })
                            .collect_view()
                    }}
                </div>
                <div class="fb-tools">
                    <div class="input-wrap">
                        <Icon name="search" size=15/>
                        <input class="input" style="height:30px;width:150px" placeholder="Filter" prop:value=move || filter.get() on:input=move |ev| filter.set(event_target_value(&ev))/>
                    </div>
                    {move || caps.get().1.then(|| view! {
                        <button class="btn sm" title="New file" on:click=new_file><Icon name="plus" size=14/>"File"</button>
                        <button class="btn sm" title="New folder" on:click=new_folder><Icon name="folder-plus" size=14/>"Folder"</button>
                    })}
                    {move || caps.get().0.then(|| view! {
                        <button class="btn sm" title="Upload files into this folder" on:click=move |_| {
                            if let Some(el) = upload_input.get_untracked() {
                                el.click();
                            }
                        }><Icon name="upload" size=14/>"Upload"</button>
                    })}
                    {(!is_image).then(|| view! {
                        <button class="btn sm ghost icon-only" title="Download this folder as .tar" on:click=move |_| download(path.get_untracked())><Icon name="download" size=14/></button>
                    })}
                    <button class="btn sm ghost icon-only" title="Refresh" on:click=move |_| refresh()><Icon name="refresh" size=14/></button>
                    <input
                        type="file"
                        multiple=true
                        node_ref=upload_input
                        style="display:none"
                        on:change=move |ev| {
                            let input = ev.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok());
                            if let Some(input) = input {
                                if let Some(files) = input.files() {
                                    upload_files(files);
                                }
                                input.set_value("");
                            }
                        }
                    />
                </div>
            </div>
            <div
                class="fb-body"
                class:has-preview=move || selected.get().is_some()
                on:dragover=move |ev: web_sys::DragEvent| {
                    if caps.get_untracked().0 {
                        ev.prevent_default();
                    }
                }
                on:drop=move |ev: web_sys::DragEvent| {
                    if caps.get_untracked().0 {
                        ev.prevent_default();
                        if let Some(files) = ev.data_transfer().and_then(|d| d.files()) {
                            upload_files(files);
                        }
                    }
                }
            >
                <div class="fb-list">{list_view}</div>
                {preview}
            </div>
        </div>
    }
}
