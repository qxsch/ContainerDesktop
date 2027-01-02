//! The parts of the local image operations that sit above the page: the Pull image dialog, the Retag dialog, the dock
//! that follows background jobs and the menu of a row's secondary actions. They are mounted once at the app root
//! (`ImageOpsHost`) so a pull or an archive goes on, and is shown, while the window is on another page.

use crate::api;
use crate::components::*;
use crate::pages::image_ops::*;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

/// Roughly the height of the row menu, to decide whether it opens upwards near the bottom of the window.
const MENU_HEIGHT: f64 = 236.0;

#[component]
pub fn ImageOpsHost() -> impl IntoView {
    let ops = expect_context::<ImageOps>();
    // Memos, so the dialogs keep what was typed while the state they follow changes.
    let pull_open = Memo::new(move |_| ops.pull.with(|p| p.is_some()));
    let retag_open = Memo::new(move |_| ops.retag.with(|r| r.as_ref().map(|i| i.id.clone())));
    view! {
        {move || pull_open.get().then(|| view! { <PullImageDialog/> })}
        {move || retag_open.get().is_some().then(|| view! { <RetagDialog/> })}
        <RowMenuPopup/>
        <JobDock/>
    }
}

/// Opens the secondary-actions menu of an image under the button that was clicked, or closes it when it is open already.
pub fn open_row_menu(ops: ImageOps, image: &str, ev: &web_sys::MouseEvent) {
    if ops.menu.with_untracked(|m| m.as_ref().is_some_and(|m| m.image == image)) {
        ops.menu.set(None);
        return;
    }
    let Some(button) = ev.current_target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else { return };
    let Some(window) = web_sys::window() else { return };
    let size = |value: Result<wasm_bindgen::JsValue, wasm_bindgen::JsValue>, fallback: f64| value.ok().and_then(|v| v.as_f64()).unwrap_or(fallback);
    let rect = button.get_bounding_client_rect();
    let position = menu_position(rect.top(), rect.bottom(), rect.right(), size(window.inner_width(), 1200.0), size(window.inner_height(), 800.0), MENU_HEIGHT);
    ops.menu.set(Some(RowMenu { image: image.to_string(), position }));
}

// ---------- Pull ----------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    Starting,
    Running,
    Done,
    Failed,
    Cancelled,
}

#[component]
fn PullImageDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    let ops = expect_context::<ImageOps>();
    let reference = RwSignal::new(ops.pull.with_untracked(|p| p.as_ref().map(|d| d.initial.clone()).unwrap_or_default()));
    let field = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(input) = field.get() {
            let _ = input.focus();
        }
    });

    let job = Memo::new(move |_| {
        let id = ops.pull.with(|p| p.as_ref().and_then(|d| d.job.clone()))?;
        ops.jobs.with(|l| l.iter().find(|j| j.id == id).cloned())
    });
    let phase = Memo::new(move |_| match job.get() {
        Some(j) => match j.state {
            ImageJobState::Running => Phase::Running,
            ImageJobState::Done => Phase::Done,
            ImageJobState::Failed => Phase::Failed,
            ImageJobState::Cancelled => Phase::Cancelled,
        },
        None if ops.pull.with(|p| p.as_ref().is_some_and(|d| d.starting)) => Phase::Starting,
        None => Phase::Idle,
    });
    let locked = move || matches!(phase.get(), Phase::Starting | Phase::Running | Phase::Done);
    let parsed = Memo::new(move |_| parse_reference(&reference.get()));
    let shown_error = move || {
        if reference.with(|r| r.trim().is_empty()) {
            return None;
        }
        parsed.get().err()
    };
    let local = move || {
        let wanted = parsed.get().ok()?.reference();
        Some(store.images.with(|l| l.iter().any(|i| i.repo_tags.iter().any(|t| canonical_image(t) == canonical_image(&wanted)))))
    };
    let known = Memo::new(move |_| {
        let mut tags: Vec<String> = store.images.with(|l| l.iter().flat_map(|i| i.repo_tags.iter().cloned()).collect());
        tags.sort();
        tags.dedup();
        tags
    });

    let submit = move || {
        if locked() {
            return;
        }
        if let Ok(parsed) = parsed.get_untracked() {
            ops.start_pull(store, parsed.reference());
        }
    };
    let run_container = move || {
        if let Some(j) = job.get_untracked() {
            ops.close_pull();
            store.container_create.set(Some(ContainerDialog::New(j.subject)));
        }
    };

    let progress = move || match (phase.get(), job.get()) {
        (Phase::Starting, _) => Some(
            view! {
                <div class="pull">
                    <div class="pull-head"><Icon name="download" size=15/><strong class="mono">"Starting the pull…"</strong></div>
                    <div class="bar wait"><i></i></div>
                </div>
            }
            .into_any(),
        ),
        (Phase::Running, Some(j)) => {
            let percent = j.percent();
            Some(
                view! {
                    <div class="pull">
                        <div class="pull-head"><Icon name="download" size=15/><strong class="mono">{job_title(&j)}</strong></div>
                        <div class=if percent.is_some() { "bar" } else { "bar wait" }><i style=percent.map(|p| format!("width:{p:.1}%")).unwrap_or_default()></i></div>
                        <div class="pull-sub">{job_detail(&j)}</div>
                    </div>
                }
                .into_any(),
            )
        }
        (Phase::Done, Some(j)) => Some(
            view! {
                <div class="pull done">
                    <div class="pull-head"><Icon name="check-circle" size=15/><strong class="mono">{job_title(&j)}</strong></div>
                    <div class="pull-sub">{job_detail(&j)}{(!j.detail.is_empty()).then(|| format!(" · {}", short_id(&j.detail)))}</div>
                </div>
            }
            .into_any(),
        ),
        (Phase::Cancelled, Some(j)) => Some(view! { <div class="pull"><div class="pull-sub">{job_title(&j)}</div></div> }.into_any()),
        (Phase::Failed, Some(j)) => Some(view! { <div class="form-error">{j.error.clone()}</div> }.into_any()),
        _ => None,
    };

    view! {
        <div class="modal-wrap" on:click=move |_| ops.close_pull()>
            <div class="modal mid narrow" role="dialog" aria-label="Pull image" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>"Pull image"</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| ops.close_pull()><Icon name="x" size=18/></button>
                </div>
                <div class="modal-body pad">
                    <div class="field">
                        <label class="field-label field-label-row">
                            <span>"Image"</span>
                            {move || local().map(|here| if here {
                                view! { <span class="badge ok">"On this machine · pulling checks for a newer one"</span> }.into_any()
                            } else {
                                view! { <span class="badge info">"Not here yet"</span> }.into_any()
                            })}
                        </label>
                        <input
                            class="input mono"
                            list="cd-pull-options"
                            placeholder="nginx:latest or ghcr.io/org/app:1.2"
                            spellcheck="false"
                            autocomplete="off"
                            node_ref=field
                            prop:value=move || reference.get()
                            prop:disabled=locked
                            on:input=move |ev| reference.set(event_target_value(&ev))
                            on:keydown=move |ev| if ev.key() == "Enter" { submit() }
                        />
                        <datalist id="cd-pull-options">
                            {move || known.get().into_iter().map(|tag| view! { <option value=tag></option> }).collect_view()}
                        </datalist>
                        {move || match shown_error() {
                            Some(e) => view! { <p class="field-hint bad">{e}</p> }.into_any(),
                            None => match parsed.get() {
                                Ok(r) if r.digest.is_none() && r.tag.is_none() => view! { <p class="field-hint">{format!("Pulls {}:latest.", r.repository)}</p> }.into_any(),
                                _ => view! { <p class="field-hint">"A name with an optional tag or digest, as for docker pull."</p> }.into_any(),
                            },
                        }}
                    </div>
                </div>
                <div class="modal-status">
                    {progress}
                    {move || ops.pull.with(|p| p.as_ref().and_then(|d| d.error.clone())).map(|e| view! { <div class="form-error">{e}</div> })}
                </div>
                <div class="modal-actions pad">
                    {move || match phase.get() {
                        Phase::Starting | Phase::Running => view! {
                            <button class="btn" title="The pull goes on; it stays in the corner of the window" on:click=move |_| ops.close_pull()>"Hide"</button>
                            <button class="btn danger" disabled=move || phase.get() == Phase::Starting on:click=move |_| if let Some(j) = job.get_untracked() { ops.cancel(&j.id) }>"Cancel pull"</button>
                        }.into_any(),
                        Phase::Done => view! {
                            <button class="btn" on:click=move |_| ops.close_pull()>"Close"</button>
                            <button class="btn primary" on:click=move |_| run_container()><Icon name="play" size=15/>"Run a container"</button>
                        }.into_any(),
                        retry => view! {
                            <button class="btn" on:click=move |_| ops.close_pull()>"Close"</button>
                            <button class="btn primary" disabled=move || parsed.with(|p| p.is_err()) on:click=move |_| submit()>
                                <Icon name="download" size=15/>{if retry == Phase::Idle { "Pull image" } else { "Try again" }}
                            </button>
                        }.into_any(),
                    }}
                </div>
            </div>
        </div>
    }
}

// ---------- Retag ----------

#[component]
fn RetagDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    let ops = expect_context::<ImageOps>();
    let Some(image) = ops.retag.get_untracked() else { return ().into_any() };
    let target = RwSignal::new(String::new());
    // Which of the image's tags goes when the new one is added; nothing by default.
    let drop_old = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    let field = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(input) = field.get() {
            let _ = input.focus();
        }
    });

    let source = StoredValue::new(image.clone());
    let plan = Memo::new(move |_| {
        let text = target.get();
        if text.trim().is_empty() {
            return None;
        }
        Some(store.images.with(|l| source.with_value(|s| retag_plan(l, s, &text))))
    });
    let close = move || ops.retag.set(None);
    let submit = move || {
        if busy.get_untracked() {
            return;
        }
        let Some(Ok(plan)) = plan.get_untracked() else { return };
        let id = source.with_value(|s| s.id.clone());
        let old = Some(drop_old.get_untracked()).filter(|t| !t.is_empty());
        busy.set(true);
        error.set(None);
        leptos::task::spawn_local(async move {
            match api::image_retag(&id, &plan.reference, old.as_deref()).await {
                Ok(done) => {
                    let mut text = format!("Tagged {}", done.tagged);
                    if let Some(removed) = &done.removed {
                        text.push_str(&format!(" and removed {removed}"));
                    }
                    store.toast(ToastKind::Ok, text);
                    if !done.warning.is_empty() {
                        store.toast(ToastKind::Info, done.warning);
                    }
                    if !busy.is_disposed() {
                        ops.retag.set(None);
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

    let name = crate::pages::images::image_label(&image);
    let tags = image.repo_tags.clone();
    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid narrow" role="dialog" aria-label="Retag image" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>"Retag image"</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                </div>
                <div class="modal-body pad">
                    <div class="field">
                        <label class="field-label">"Image"</label>
                        <div class="retag-source"><Icon name="layers" size=16/><strong class="mono" title=name.clone()>{name.clone()}</strong><span class="chip tone-violet">{short_id(&image.id)}</span></div>
                    </div>
                    <div class="field">
                        <label class="field-label">"New name"</label>
                        <input
                            class="input mono"
                            placeholder="repository:tag, such as team/app:2.0"
                            spellcheck="false"
                            autocomplete="off"
                            node_ref=field
                            prop:value=move || target.get()
                            on:input=move |ev| target.set(event_target_value(&ev))
                            on:keydown=move |ev| if ev.key() == "Enter" { submit() }
                        />
                        {move || match plan.get() {
                            None => view! { <p class="field-hint">"The image gets this extra name. Without a tag it is called latest."</p> }.into_any(),
                            Some(Err(e)) => view! { <p class="field-hint bad">{e}</p> }.into_any(),
                            Some(Ok(p)) => view! {
                                <p class="field-hint">{format!("Adds the tag {}.", p.reference)}</p>
                                {p.takes_from.map(|from| view! {
                                    <p class="field-hint warn"><Icon name="alert" size=13/>{format!("That name belongs to {from} now. It moves to this image, and that image loses it.")}</p>
                                })}
                            }.into_any(),
                        }}
                    </div>
                    {(!tags.is_empty()).then(|| view! {
                        <div class="field">
                            <label class="field-label">"Old name"</label>
                            <select class="input" prop:value=move || drop_old.get() on:change=move |ev| drop_old.set(event_target_value(&ev))>
                                <option value="">"Keep it"</option>
                                {tags.iter().map(|t| view! { <option value=t.clone()>{format!("Remove {t} (rename)")}</option> }).collect_view()}
                            </select>
                        </div>
                    })}
                    {move || error.get().map(|e| view! { <div class="form-error">{e}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || busy.get() || !matches!(plan.get(), Some(Ok(_))) on:click=move |_| submit()>
                        <Icon name="tag" size=15/>{move || if busy.get() { "Tagging…" } else { "Retag" }}
                    </button>
                </div>
            </div>
        </div>
    }
    .into_any()
}

// ---------- Row menu ----------

pub(crate) fn load_into_kube(store: Store, reference: String) {
    store.toast(ToastKind::Info, format!("Loading {reference} into the cluster…"));
    store.run(async move { api::kube_load_image(&reference).await.map(|_| format!("{reference} is available in the cluster")) });
}

#[component]
fn RowMenuPopup() -> impl IntoView {
    let store = expect_context::<Store>();
    let ops = expect_context::<ImageOps>();
    move || {
        let menu = ops.menu.get()?;
        let image = store.images.with(|l| l.iter().find(|i| i.id == menu.image).cloned())?;
        let pinned = ops.is_pinned(&image.id);
        let reference = image.repo_tags.first().cloned();
        let kube_ready = store.kube.with(|k| k.state == KubeState::Running);
        let (pull_ref, retag_image, save_id, pin_image, kube_ref) = (reference.clone(), image.clone(), image.id.clone(), image.clone(), reference.clone());
        Some(view! {
            <div class="iop-menu-backdrop" on:click=move |_| ops.menu.set(None) on:contextmenu=move |ev| { ev.prevent_default(); ops.menu.set(None) }></div>
            <div class="iop-menu" role="menu" style=menu.position.clone()>
                {pull_ref.map(|r| view! {
                    <button class="iop-menu-item" role="menuitem" title="Pull this name again to get a newer image" on:click=move |_| ops.start_pull(store, r.clone())><Icon name="download" size=15/>"Pull again"</button>
                })}
                <button class="iop-menu-item" role="menuitem" on:click=move |_| { ops.menu.set(None); ops.retag.set(Some(retag_image.clone())) }><Icon name="tag" size=15/>"Retag…"</button>
                <button class="iop-menu-item" role="menuitem" on:click=move |_| ops.save(store, vec![save_id.clone()])><Icon name="save" size=15/>"Save to TAR…"</button>
                {kube_ref.map(|r| view! {
                    <button class="iop-menu-item" role="menuitem" disabled=!kube_ready title=if kube_ready { "" } else { "The Kubernetes cluster is not running" } on:click=move |_| {
                        ops.menu.set(None);
                        load_into_kube(store, r.clone());
                    }><Icon name="kube" size=15/>"Load into Kubernetes"</button>
                })}
                <div class="iop-menu-sep" role="separator"></div>
                <button class="iop-menu-item" role="menuitem" title=if pinned { "The app's prune can remove it again" } else { "The app's prune leaves it alone" } on:click=move |_| ops.set_pinned(store, vec![pin_image.clone()], !pinned)>
                    <Icon name="pin" size=15/>{if pinned { "Unpin from prune" } else { "Pin against prune" }}
                </button>
            </div>
        })
    }
}

// ---------- Job dock ----------

/// Whether a job is listed in the dock: not while the Pull dialog is showing it.
fn in_dock(pull: &Option<PullDialog>, job: &ImageJob) -> bool {
    !dialog_follows(pull, job)
}

#[component]
fn JobDock() -> impl IntoView {
    let ops = expect_context::<ImageOps>();
    let ids = Memo::new(move |_| {
        let pull = ops.pull.get();
        ops.jobs.with(|l| l.iter().filter(|j| in_dock(&pull, j)).map(|j| j.id.clone()).collect::<Vec<_>>())
    });
    view! {
        <div class="iop-dock" aria-live="polite">
            <For each=move || ids.get() key=|id| id.clone() let:id>
                <JobCard id=id/>
            </For>
        </div>
    }
}

#[component]
fn JobCard(id: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let ops = expect_context::<ImageOps>();
    let job = Memo::new({
        let id = id.clone();
        move |_| ops.jobs.with(|l| l.iter().find(|j| j.id == id).cloned())
    });
    move || {
        let j = job.get()?;
        let percent = j.percent();
        let (icon, tone) = match (j.kind, j.state) {
            (_, ImageJobState::Failed) => ("alert", "iop-job failed"),
            (_, ImageJobState::Done) => ("check-circle", "iop-job done"),
            (_, ImageJobState::Cancelled) => ("x-circle", "iop-job"),
            (ImageJobKind::Pull, _) => ("download", "iop-job"),
            (ImageJobKind::Save, _) => ("save", "iop-job"),
            (ImageJobKind::Load, _) => ("upload", "iop-job"),
        };
        let (cancel_id, dismiss_id, retry_id) = (j.id.clone(), j.id.clone(), j.id.clone());
        let (subject, path, kind, state) = (j.subject.clone(), j.path.clone(), j.kind, j.state);
        let detail = job_detail(&j);
        let here = store.status.with(|s| s.connected && j.endpoint == s.endpoint);
        Some(view! {
            <div class=tone role="status">
                <div class="iop-job-head">
                    <Icon name=icon size=15/>
                    <strong title=job_title(&j)>{job_title(&j)}</strong>
                    {(!j.running()).then(|| view! {
                        <button class="btn ghost icon-only sm" title="Dismiss" on:click=move |_| ops.dismiss(&dismiss_id)><Icon name="x" size=14/></button>
                    })}
                </div>
                {j.running().then(|| view! {
                    <div class=if percent.is_some() { "bar" } else { "bar wait" }><i style=percent.map(|p| format!("width:{p:.1}%")).unwrap_or_default()></i></div>
                })}
                {(!here).then(|| view! { <div class="pull-sub">{format!("Engine: {}", j.context)}</div> })}
                {(!detail.is_empty()).then(|| view! { <div class=if state == ImageJobState::Failed { "iop-job-error" } else { "pull-sub" }>{detail}</div> })}
                <div class="iop-job-actions">
                    {j.running().then(|| view! {
                        <button class="btn sm" on:click=move |_| ops.cancel(&cancel_id)>"Cancel"</button>
                    })}
                    {(here && state == ImageJobState::Done && kind == ImageJobKind::Pull).then(|| {
                        let subject = subject.clone();
                        view! { <button class="btn sm" on:click=move |_| store.container_create.set(Some(ContainerDialog::New(subject.clone())))><Icon name="play" size=13/>"Run a container"</button> }
                    })}
                    {(state == ImageJobState::Done && kind == ImageJobKind::Save && !path.is_empty()).then(|| {
                        let path = path.clone();
                        view! {
                            <button class="btn sm" on:click=move |_| {
                                let path = path.clone();
                                leptos::task::spawn_local(async move {
                                    if let Err(e) = api::reveal_path(&path).await {
                                        store.toast(ToastKind::Bad, e);
                                    }
                                });
                            }><Icon name="folder" size=13/>"Show in folder"</button>
                        }
                    })}
                    {(here && state == ImageJobState::Failed && kind == ImageJobKind::Pull).then(|| {
                        let subject = subject.clone();
                        view! { <button class="btn sm" on:click=move |_| { ops.dismiss(&retry_id); ops.start_pull(store, subject.clone()) }>"Try again"</button> }
                    })}
                    {(here && state == ImageJobState::Failed && kind == ImageJobKind::Load).then(|| {
                        let retry_id = j.id.clone();
                        view! { <button class="btn sm" on:click=move |_| { ops.dismiss(&retry_id); ops.load(store) }>"Choose another file…"</button> }
                    })}
                </div>
            </div>
        })
    }
}
