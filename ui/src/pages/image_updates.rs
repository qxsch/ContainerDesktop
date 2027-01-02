//! Images → Updates: whether local tags moved in their registries, who signed the images (Cosign), and the week-long
//! rollback points that pulls leave behind. Registry digests come from HEAD requests, which Docker Hub does not count
//! against its pull limit; nothing is pulled until the user asks for it.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::pages::image_ops::ImageOps;
use crate::pages::scanners;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::collections::HashMap;

fn now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

fn date(unix: i64) -> String {
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(unix as f64 * 1000.0));
    date.to_locale_date_string("default", &wasm_bindgen::JsValue::UNDEFINED).into()
}

/// The first 12 hex digits of a digest, the way image IDs are shortened.
pub fn short_digest(digest: &str) -> String {
    digest.strip_prefix("sha256:").unwrap_or(digest).chars().take(12).collect()
}

/// Updates first, then failures, then the rest by name.
fn order(state: UpdateState) -> u8 {
    match state {
        UpdateState::Available => 0,
        UpdateState::Failed => 1,
        UpdateState::Current => 2,
        UpdateState::Unknown => 3,
    }
}

/// The image a decision is about: the registry's newer one when there is an update, the local one otherwise.
pub(crate) fn target_digest(update: &ImageUpdate) -> Option<String> {
    match update.state {
        UpdateState::Available => update.remote_digest.clone(),
        _ => update.local_digest.clone(),
    }
}

fn same_tag(a: &str, b: &str) -> bool {
    canonical_image(a) == canonical_image(b)
}

/// Packages that a pull added, removed or changed, by name and type.
#[derive(Clone, PartialEq, Default, Debug)]
pub struct PackageDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// Name, older version, newer version.
    pub changed: Vec<(String, String, String)>,
}

impl PackageDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

pub fn package_diff(older: &[SbomPackage], newer: &[SbomPackage]) -> PackageDiff {
    let index = |list: &[SbomPackage]| -> HashMap<(String, String), String> {
        list.iter().map(|p| ((p.package_type.clone(), p.name.clone()), p.version.clone())).collect()
    };
    let (old, new) = (index(older), index(newer));
    let mut diff = PackageDiff::default();
    for (key, version) in &new {
        match old.get(key) {
            None => diff.added.push(format!("{} {version}", key.1)),
            Some(before) if before != version => diff.changed.push((key.1.clone(), before.clone(), version.clone())),
            _ => {}
        }
    }
    for (key, version) in &old {
        if !new.contains_key(key) {
            diff.removed.push(format!("{} {version}", key.1));
        }
    }
    diff.added.sort();
    diff.removed.sort();
    diff.changed.sort();
    diff
}

/// Severity counts that differ or are not zero, older → newer.
pub fn severity_delta(older: SeverityCounts, newer: SeverityCounts) -> Vec<(&'static str, &'static str, u32, u32)> {
    [
        ("Critical", "sev-crit", older.critical, newer.critical),
        ("High", "sev-high", older.high, newer.high),
        ("Medium", "sev-med", older.medium, newer.medium),
        ("Low", "sev-low", older.low, newer.low),
    ]
    .into_iter()
    .filter(|(_, _, a, b)| a != b || *a > 0)
    .collect()
}

/// Compares every local tag with its registry, from the Updates tab or the command palette.
pub fn check_all(store: Store) {
    check(store, None);
}

pub(crate) fn check(store: Store, ids: Option<Vec<String>>) {
    if store.image_updates_busy.get_untracked() {
        return;
    }
    if !store.connected() {
        store.toast(ToastKind::Bad, "Connect to an engine to check its images for updates.");
        return;
    }
    store.image_updates_busy.set(true);
    let source = store.engine_scope();
    let whole = ids.is_none();
    leptos::task::spawn_local(async move {
        let result = api::image_updates_check(ids.as_deref()).await;
        store.image_updates_busy.set(false);
        if store.engine_scope() != source {
            return;
        }
        match result {
            Ok(list) => {
                if whole {
                    let (kind, text) = check_summary(&list);
                    store.toast(kind, text);
                }
                // The images an update would bring are verified right away; the rest when asked.
                let pending: Vec<(String, String)> = list
                    .iter()
                    .filter(|u| u.state == UpdateState::Available)
                    .filter_map(|u| Some((u.reference.clone(), u.remote_digest.clone()?)))
                    .collect();
                store.image_updates.set(list);
                verify_all(store, pending, false);
            }
            Err(e) => store.toast(ToastKind::Bad, format!("Could not check for updates: {e}")),
        }
    });
}

pub fn check_summary(list: &[ImageUpdate]) -> (ToastKind, String) {
    let count = |state| list.iter().filter(|u| u.state == state).count();
    let (available, failed) = (count(UpdateState::Available), count(UpdateState::Failed));
    let failed_text = match failed {
        0 => String::new(),
        1 => " One registry could not be asked.".into(),
        n => format!(" {n} tags could not be checked."),
    };
    match available {
        0 if list.is_empty() => (ToastKind::Info, "No local image tags to check.".into()),
        0 if failed == 0 && count(UpdateState::Unknown) > 0 => (ToastKind::Info, "No updates found. Some tags have no registry digest to compare.".into()),
        0 if failed == 0 => (ToastKind::Ok, "Every image is up to date with its registry.".into()),
        0 => (ToastKind::Info, format!("No updates found.{failed_text}")),
        1 => (ToastKind::Info, format!("1 image has an update.{failed_text}")),
        n => (ToastKind::Info, format!("{n} images have updates.{failed_text}")),
    }
}

async fn verify_one(store: Store, reference: String, digest: String) {
    let key = signature_key(&reference, &digest);
    let generation = store.signer_generation.get_untracked();
    if store.image_verifying.with_untracked(|v| v.contains(&key)) {
        return;
    }
    store.image_verifying.update(|v| {
        v.insert(key.clone());
    });
    let result = api::image_verify(&reference, Some(&digest)).await;
    if generation != store.signer_generation.get_untracked() {
        return;
    }
    store.image_verifying.update(|v| {
        v.remove(&key);
    });
    match result {
        Ok(check) => store.image_signatures.update(|m| {
            m.insert(key, check);
        }),
        Err(e) => store.toast(ToastKind::Bad, format!("Could not verify {reference}: {e}")),
    }
}

pub(crate) fn verify(store: Store, reference: String, digest: String) {
    leptos::task::spawn_local(verify_one(store, reference, digest));
}

/// Verifies one image after another, so a long list does not flood the registries. `again` also repeats earlier checks.
fn verify_all(store: Store, list: Vec<(String, String)>, again: bool) {
    leptos::task::spawn_local(async move {
        for (reference, digest) in list {
            if !again && store.image_signatures.with_untracked(|m| m.contains_key(&signature_key(&reference, &digest))) {
                continue;
            }
            verify_one(store, reference, digest).await;
        }
    });
}

/// Keeps the last check, the signature checks and the rollback points loaded while the Images page is open, and reads
/// them again whenever the engine, the page data or a pull changes what the tags point at.
pub fn watch(store: Store, ops: ImageOps) {
    let engine = Memo::new(move |_| store.status.with(|s| (s.connected, s.endpoint.clone())));
    let finished_pulls = Memo::new(move |_| {
        ops.jobs.with(|l| l.iter().filter(|j| j.kind == ImageJobKind::Pull && j.state == ImageJobState::Done).count())
    });
    Effect::new(move |_| {
        engine.track();
        store.refresh_tick.track();
        finished_pulls.track();
        load(store);
    });
}

/// Reads what the backend already knows: the last check, earlier signature checks and the rollback points.
pub(crate) fn load(store: Store) {
    if !store.connected() {
        return;
    }
    let source = store.engine_scope();
    let generation = store.signer_generation.get_untracked();
    leptos::task::spawn_local(async move {
        let updates = api::image_updates().await;
        let signatures = api::image_signatures().await;
        let rollbacks = api::image_rollbacks().await;
        if store.engine_scope() != source {
            return;
        }
        if let Ok(list) = updates {
            if !store.image_updates_busy.get_untracked() && store.image_updates.with_untracked(|l| l != &list) {
                store.image_updates.set(list);
            }
        }
        if let (Ok(list), true) = (signatures, generation == store.signer_generation.get_untracked()) {
            store.image_signatures.update(|m| {
                for check in list {
                    m.insert(signature_key(&check.reference, &check.digest), check);
                }
            });
        }
        if let Ok(list) = rollbacks {
            if store.image_rollbacks.with_untracked(|l| l != &list) {
                store.image_rollbacks.set(list);
            }
        }
    });
}

#[derive(Clone, PartialEq, Default)]
struct SignerForm {
    signer: TrustedSigner,
    /// The signer being edited; `None` adds one.
    index: Option<usize>,
    keyless: bool,
    error: String,
}

#[derive(Clone, Copy)]
struct Signers {
    list: RwSignal<Vec<TrustedSigner>>,
    loaded: RwSignal<bool>,
    form: RwSignal<Option<SignerForm>>,
    saving: RwSignal<bool>,
}

impl Signers {
    /// Opens the form filled in from a signature that is valid but not trusted yet.
    fn trust(self, check: &SignatureCheck) {
        let repository = qualified_repository(&check.reference);
        let scope = repository.rsplit_once('/').map(|(prefix, _)| format!("{prefix}/")).unwrap_or_default();
        let keyless = check.method != "key";
        self.form.set(Some(SignerForm {
            signer: TrustedSigner {
                name: scope.trim_end_matches('/').to_string(),
                scope,
                identity: if keyless { check.signer.clone() } else { String::new() },
                issuer: if keyless { check.issuer.clone() } else { String::new() },
                public_key: String::new(),
            },
            index: None,
            keyless,
            error: String::new(),
        }));
        scroll_to_signers();
    }

    /// Saves the list; the signatures checked against the old list are verified again.
    fn save(self, store: Store, list: Vec<TrustedSigner>) {
        if !self.loaded.get_untracked() || self.saving.get_untracked() {
            return;
        }
        self.saving.set(true);
        leptos::task::spawn_local(async move {
            let result = api::image_signers_save(&list).await;
            self.saving.try_set(false);
            match result {
                Ok(saved) => {
                    self.list.try_set(saved);
                    self.form.try_set(None);
                    let checked: Vec<(String, String)> =
                        store.image_signatures.with_untracked(|m| m.values().map(|c| (c.reference.clone(), c.digest.clone())).collect());
                    store.signer_generation.update(|n| *n += 1);
                    store.image_verifying.update(|v| v.clear());
                    store.image_signatures.set(HashMap::new());
                    store.toast(ToastKind::Ok, "Trusted signers saved.");
                    verify_all(store, checked, true);
                }
                Err(e) if self.form.is_disposed() => store.toast(ToastKind::Bad, e),
                Err(e) => self.form.update(|f| match f {
                    Some(f) => f.error = e.clone(),
                    None => store.toast(ToastKind::Bad, e.clone()),
                }),
            }
        });
    }
}

fn scroll_to_signers() {
    crate::palette::scroll_to("trusted-signers");
}

pub(crate) fn roll_back(store: Store, point: RollbackPoint) {
    let (title, text, label) = if point.rolled_back {
        (
            format!("Use the newer {} again?", point.reference),
            format!("The tag points at {} again, the image its last pull brought.", short_id(&point.previous_id)),
            "Use newer image",
        )
    } else {
        (
            format!("Roll back {}?", point.reference),
            format!(
                "The tag points at {} again, the image it had before the last pull. Containers keep the image they were created from: recreate them to run the older one. Rolling back again returns to the newer image.",
                short_id(&point.previous_id)
            ),
            "Roll back",
        )
    };
    let reference = point.reference.clone();
    store.confirm(title, text, label, false, move || {
        let reference = reference.clone();
        leptos::task::spawn_local(async move {
            match api::image_rollback(&reference).await {
                Ok(point) => {
                    store.toast(
                        ToastKind::Ok,
                        if point.rolled_back {
                            format!("{reference} points at {} again.", short_id(&point.current_id))
                        } else {
                            format!("{reference} uses the newer image again.")
                        },
                    );
                    store.image_rollbacks.update(|l| {
                        if let Some(p) = l.iter_mut().find(|p| p.reference == point.reference) {
                            *p = point;
                        }
                    });
                    if let Ok(list) = api::image_updates().await {
                        store.image_updates.set(list);
                    }
                    store.reload();
                }
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        });
    });
}

#[derive(Clone, Copy, PartialEq)]
enum Filter {
    All,
    Available,
    Attention,
}

fn needs_attention(store: Store, update: &ImageUpdate) -> bool {
    update.state == UpdateState::Failed
        || target_digest(update).is_some_and(|d| {
            store.image_signatures.with(|m| m.get(&signature_key(&update.reference, &d)).is_some_and(|c| matches!(c.state, SignatureState::Invalid | SignatureState::Failed)))
        })
}

#[component]
pub fn Updates() -> impl IntoView {
    let store = expect_context::<Store>();
    let signers = Signers { list: RwSignal::new(Vec::new()), loaded: RwSignal::new(false), form: RwSignal::new(None), saving: RwSignal::new(false) };
    provide_context(signers);
    let filter = RwSignal::new(Filter::All);

    let engine = Memo::new(move |_| store.status.with(|s| (s.connected, s.endpoint.clone())));
    Effect::new(move |_| {
        engine.track();
        if store.connected() {
            leptos::task::spawn_local(async move { crate::data::load_security(store, false).await });
        }
    });
    leptos::task::spawn_local(async move {
        match api::image_signers().await {
            Ok(list) => {
                signers.list.try_set(list);
                signers.loaded.try_set(true);
            }
            Err(e) => store.toast(ToastKind::Bad, format!("Could not read trusted signers: {e}")),
        }
    });

    let count = move |state: UpdateState| store.image_updates.with(|l| l.iter().filter(|u| u.state == state).count());
    let checked = move || store.image_updates.with(|l| l.iter().map(|u| u.checked).max().unwrap_or_default());
    let attention = move || store.image_updates.with(|l| l.iter().filter(|u| needs_attention(store, u)).count());
    let rows = Memo::new(move |_| {
        let mut list: Vec<ImageUpdate> = store.image_updates.with(|l| {
            l.iter()
                .filter(|u| match filter.get() {
                    Filter::All => true,
                    Filter::Available => u.state == UpdateState::Available,
                    Filter::Attention => needs_attention(store, u),
                })
                .cloned()
                .collect()
        });
        list.sort_by(|a, b| order(a.state).cmp(&order(b.state)).then_with(|| a.reference.cmp(&b.reference)));
        list
    });
    let subtitle = move || {
        let when = checked();
        if store.image_updates_busy.get() {
            "Asking the registries…".to_string()
        } else if when == 0 {
            "Compare each local tag with its registry, verify signatures and roll back a pull".to_string()
        } else {
            format!("{} tags · checked {}", store.image_updates.with(|l| l.len()), fmt::ago_unix(when))
        }
    };
    let update_all = move || {
        let list: Vec<String> = store.image_updates.with_untracked(|l| {
            l.iter().filter(|u| u.state == UpdateState::Available).map(|u| u.reference.clone()).collect()
        });
        for reference in list {
            leptos::task::spawn_local(async move {
                if let Err(e) = api::image_pull(&reference).await {
                    store.toast(ToastKind::Bad, e);
                }
            });
        }
    };

    view! {
        <div class="page upd">
            {page_head(
                "Updates",
                subtitle,
                view! {
                    <button class="btn primary" disabled=move || store.image_updates_busy.get() || !store.connected()
                        title="Ask each image's registry what its tag points at now, without pulling"
                        on:click=move |_| check_all(store)>
                        <Icon name="refresh" size=15/>{move || if store.image_updates_busy.get() { "Checking…" } else { "Check for updates" }}
                    </button>
                    <button class="btn" title="Who may sign the images you trust" on:click=move |_| scroll_to_signers()>
                        <Icon name="key" size=15/>"Trusted signers"
                    </button>
                },
            )}
            <div class="upd-tiles">
                <div class="upd-tile accent"><span class="upd-tile-value">{move || count(UpdateState::Available)}</span><span class="upd-tile-label">"Updates available"</span></div>
                <div class="upd-tile ok"><span class="upd-tile-value">{move || count(UpdateState::Current)}</span><span class="upd-tile-label">"Up to date"</span></div>
                <div class="upd-tile"><span class="upd-tile-value">{move || count(UpdateState::Unknown)}</span><span class="upd-tile-label" title="Built or loaded here, so there is no registry digest to compare">"Not comparable"</span></div>
                <div class="upd-tile warn"><span class="upd-tile-value">{move || attention()}</span><span class="upd-tile-label" title="Registries that could not be asked, and signatures that did not verify">"Need attention"</span></div>
                <div class="upd-tile"><span class="upd-tile-value">{move || store.image_rollbacks.with(|l| l.len())}</span><span class="upd-tile-label" title="Images kept for a week after a pull replaced them">"Rollback points"</span></div>
            </div>
            <div class="page-actions iop-tools">
                <div class="seg" role="group" aria-label="Show">
                    <button aria-pressed=move || (filter.get() == Filter::All).to_string() class:on=move || filter.get() == Filter::All on:click=move |_| filter.set(Filter::All)>"All"</button>
                    <button aria-pressed=move || (filter.get() == Filter::Available).to_string() class:on=move || filter.get() == Filter::Available on:click=move |_| filter.set(Filter::Available)>
                        "Updates"<span class="count">{move || count(UpdateState::Available)}</span>
                    </button>
                    <button aria-pressed=move || (filter.get() == Filter::Attention).to_string() class:on=move || filter.get() == Filter::Attention on:click=move |_| filter.set(Filter::Attention)>
                        "Needs attention"<span class="count">{move || attention()}</span>
                    </button>
                </div>
                <span style="flex:1"></span>
                <button class="btn" disabled=move || count(UpdateState::Available) == 0 title="Pull every image that has an update; the older images stay a week to roll back to"
                    on:click=move |_| update_all()>
                    <Icon name="download" size=15/>"Update all"
                </button>
            </div>
            <div class="table-wrap upd-table" role="region" aria-label="Image update results" tabindex="0">
                {move || {
                    if store.image_updates.with(|l| l.is_empty()) {
                        return if store.image_updates_busy.get() {
                            skeleton_rows(5).into_any()
                        } else {
                            view! {
                                <div class="empty">
                                    <Icon name="refresh" size=28/>
                                    <h3>"Not checked yet"</h3>
                                    <p class="muted">"Check for updates asks each registry which image a tag points at now, with HEAD requests that do not count against Docker Hub's pull limit. Nothing is pulled until you choose to."</p>
                                    <button class="btn primary empty-action" disabled=move || !store.connected() on:click=move |_| check_all(store)><Icon name="refresh" size=15/>"Check for updates"</button>
                                </div>
                            }.into_any()
                        };
                    }
                    if rows.with(|r| r.is_empty()) {
                        return empty_state("check-circle", "Nothing to show", "No image matches this filter.").into_any();
                    }
                    view! {
                        <table class="table upd-list">
                            <thead><tr>
                                <th>"Image"</th>
                                <th>"Status"</th>
                                <th title="What the local image was pulled as, and what the tag points at in the registry now">"Digest"</th>
                                <th title="Cosign signature of the image an update would bring, or of the local image">"Signature"</th>
                                <th title="Packages in the last SBOM and the combined findings of the last scans, of the local image">"Packages · vulnerabilities"</th>
                                <th class="right">"Actions"</th>
                            </tr></thead>
                            <tbody>
                                <For each=move || rows.get() key=|u| u.clone() let:update>
                                    <UpdateRow update=update/>
                                </For>
                            </tbody>
                        </table>
                    }.into_any()
                }}
            </div>
            <Rollbacks/>
            <SignerList/>
        </div>
    }
}

#[component]
fn UpdateRow(update: ImageUpdate) -> impl IntoView {
    let store = expect_context::<Store>();
    let ops = expect_context::<ImageOps>();
    let signers = expect_context::<Signers>();
    let reference = update.reference.clone();
    let image_id = update.image_id.clone();
    let target = target_digest(&update);
    let (status, status_class) = match update.state {
        UpdateState::Available => ("Update available", "badge accent"),
        UpdateState::Current => ("Up to date", "badge ok"),
        UpdateState::Unknown => ("Not comparable", "badge"),
        UpdateState::Failed => ("Check failed", "badge bad"),
    };
    let status_title = if update.detail.is_empty() { format!("Checked {}", fmt::ago_unix(update.checked)) } else { update.detail.clone() };
    let digests = match (&update.local_digest, &update.remote_digest, update.state) {
        (Some(local), Some(remote), UpdateState::Available) => view! {
            <span class="upd-digest moved" title=format!("Local: {local}\nRegistry: {remote}")>
                <span class="chip">{short_digest(local)}</span><Icon name="arrow-up" size=12/><span class="chip tone-violet">{short_digest(remote)}</span>
            </span>
        }.into_any(),
        (Some(local), _, _) => view! { <span class="upd-digest" title=local.clone()><span class="chip">{short_digest(local)}</span></span> }.into_any(),
        _ => view! { <span class="faint">"—"</span> }.into_any(),
    };
    let rollback = {
        let reference = reference.clone();
        Memo::new(move |_| store.image_rollbacks.with(|l| l.iter().find(|p| same_tag(&p.reference, &reference)).cloned()))
    };
    let security_id = image_id.clone();
    let packages = Memo::new(move |_| {
        store.image_security.with(|m| m.get(&security_id).map(|s| (s.packages, s.fixable, s.scanned())))
    });
    let (pull_ref, verify_ref, open_id) = (reference.clone(), reference.clone(), image_id.clone());
    let verify_target = target.clone();
    let available = update.state == UpdateState::Available;
    view! {
        <tr class="row">
            <td>
                <div class="cell-main">
                    <Icon name="layers" size=18/>
                    <span class="names" title=reference.clone()><strong>{reference.clone()}</strong>
                        <span class="mono">{short_id(&image_id)}</span>
                    </span>
                    {move || rollback.get().map(|p| view! {
                        <span class="badge upd-rbmark" title=format!("Rollback point until {}", date(p.expires))>
                            <Icon name="history" size=12/>{if p.rolled_back { "rolled back" } else { "rollback" }}
                        </span>
                    })}
                </div>
            </td>
            <td><span class=status_class title=status_title>{status}</span></td>
            <td>{digests}</td>
            <td>{signature_cell(store, signers, reference.clone(), target.clone(), available)}</td>
            <td>
                <div class="upd-sec">
                    {move || match packages.get() {
                        Some((Some(n), _, _)) => view! { <span class="upd-pkgs" title="Packages in the last SBOM">{fmt::count(n as u64, "package")}</span> }.into_any(),
                        _ => view! { <span class="upd-pkgs faint" title="No SBOM yet: generate one with Syft in the image's Security tab">"No SBOM"</span> }.into_any(),
                    }}
                    {scanners::security_cell(store, image_id.clone())}
                    {move || match packages.get() {
                        Some((_, fixable, true)) if fixable > 0 && available => Some(view! {
                            <span class="upd-fix" title="Findings with a fixed version; the update may include those fixes">{format!("{fixable} fixable")}</span>
                        }),
                        _ => None,
                    }}
                </div>
            </td>
            <td class="right">
                <span class="upd-actions">
                    {available.then(|| view! {
                        <button class="btn primary sm" title="Pull the newer image; the current one stays a week to roll back to"
                            on:click=move |_| ops.start_pull(store, pull_ref.clone())>
                            <Icon name="download" size=14/>"Update"
                        </button>
                    })}
                    {move || rollback.get().map(|p| {
                        let label = if p.rolled_back { "Use newer" } else { "Roll back" };
                        let title = if p.rolled_back { "Point the tag at the image the last pull brought" } else { "Point the tag at the image it had before the last pull" };
                        // Next to Update only the icon fits; the Roll back card below names it in full.
                        view! {
                            <button class=if available { "btn ghost icon-only sm" } else { "btn sm" } title=title aria-label=label on:click=move |_| roll_back(store, p.clone())>
                                <Icon name="history" size=14/>{(!available).then_some(label)}
                            </button>
                        }
                    })}
                    {verify_target.map(|digest| {
                        let busy_digest = signature_key(&verify_ref, &digest);
                        let checked_digest = busy_digest.clone();
                        let checked = move || store.image_signatures.with(|m| m.contains_key(&checked_digest));
                        view! {
                            <button class="btn ghost icon-only sm" title="Verify the Cosign signature again"
                                class:upd-unchecked=move || !checked()
                                disabled=move || store.image_verifying.with(|v| v.contains(&busy_digest))
                                on:click=move |_| verify(store, verify_ref.clone(), digest.clone())>
                                <Icon name="shield" size=15/>
                            </button>
                        }
                    })}
                    <button class="btn ghost icon-only sm" title="Image details" on:click=move |_| store.open_image(open_id.clone(), None)>
                        <Icon name="info" size=15/>
                    </button>
                </span>
            </td>
        </tr>
    }
}

fn signature_cell(store: Store, signers: Signers, reference: String, digest: Option<String>, update: bool) -> AnyView {
    let Some(digest) = digest else {
        return view! { <span class="faint" title="No registry digest, so there is nothing to verify">"—"</span> }.into_any();
    };
    let whose = if update { "the newer image" } else { "this image" };
    let key = signature_key(&reference, &digest);
    view! {
        <div class="upd-sig-cell">
            {move || {
                if store.image_verifying.with(|v| v.contains(&key)) {
                    return view! { <span class="sec-state scanning"><span class="spin-dot"></span>"Verifying…"</span> }.into_any();
                }
                match store.image_signatures.with(|m| m.get(&key).cloned()) {
                    None => {
                        let (reference, digest) = (reference.clone(), digest.clone());
                        view! {
                            <button class="btn ghost sm" title=format!("Look for Cosign signatures of {whose}") on:click=move |_| verify(store, reference.clone(), digest.clone())>
                                <Icon name="shield" size=14/>"Verify"
                            </button>
                        }.into_any()
                    }
                    Some(check) => signature_badge(signers, check),
                }
            }}
        </div>
    }
    .into_any()
}

fn signature_badge(signers: Signers, check: SignatureCheck) -> AnyView {
    let (label, class, icon) = match check.state {
        SignatureState::Verified => ("Verified", "upd-sig ok", "check-circle"),
        SignatureState::Signed => ("Signed", "upd-sig info", "shield"),
        SignatureState::Unsigned => ("Unsigned", "upd-sig none", "minus"),
        SignatureState::Invalid => ("Invalid", "upd-sig bad", "x-circle"),
        SignatureState::Unsupported => ("Not verifiable", "upd-sig warn", "alert"),
        SignatureState::Failed => ("Check failed", "upd-sig warn", "alert"),
        SignatureState::Unknown => ("Unknown", "upd-sig none", "info"),
    };
    let mut title = check.detail.clone();
    if !check.issuer.is_empty() {
        title.push_str(&format!("\nIssuer: {}", check.issuer));
    }
    if check.logged > 0 {
        title.push_str(&format!("\nLogged in Rekor {}", date(check.logged)));
    }
    let signer = match check.method.as_str() {
        "key" if check.signer.is_empty() => "signed with a key".to_string(),
        _ => check.signer.clone(),
    };
    let trustable = check.state == SignatureState::Signed;
    let trust = check.clone();
    view! {
        <span class=class title=title.trim().to_string()><Icon name=icon size=13/>{label}</span>
        {(!signer.is_empty()).then(|| view! { <span class="upd-signer" title=signer.clone()>{signer.clone()}</span> })}
        {trustable.then(|| view! {
            <button class="btn ghost sm upd-trust" title="Add this signer to the trusted signers" on:click=move |_| signers.trust(&trust)>"Trust…"</button>
        })}
    }
    .into_any()
}

#[component]
fn Rollbacks() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="card upd-card">
            <div class="card-head">
                <h3>"Roll back"<span class="count">{move || store.image_rollbacks.with(|l| l.len())}</span></h3>
                <span class="hint">{format!("Each pull that replaces an image keeps the older one for {ROLLBACK_DAYS} days")}</span>
            </div>
            {move || {
                let list = store.image_rollbacks.get();
                if list.is_empty() {
                    return view! {
                        <p class="muted">"No rollback points. When a pull brings a newer image under a tag, the older image is kept and pinned against pruning here for a week."</p>
                    }.into_any();
                }
                view! {
                    <div class="upd-rbs">
                        <For each=move || store.image_rollbacks.get() key=|p| format!("{}|{}|{}", p.reference, p.current_id, p.rolled_back) let:point>
                            <RollbackCard point=point/>
                        </For>
                    </div>
                }.into_any()
            }}
        </div>
    }
}

#[component]
fn RollbackCard(point: RollbackPoint) -> impl IntoView {
    let store = expect_context::<Store>();
    let (older, newer) = if point.rolled_back {
        (point.current_id.clone(), point.previous_id.clone())
    } else {
        (point.previous_id.clone(), point.current_id.clone())
    };
    let diff = RwSignal::new(None::<Option<PackageDiff>>);
    {
        let (older, newer) = (older.clone(), newer.clone());
        leptos::task::spawn_local(async move {
            let (a, b) = (api::image_reports(&older).await, api::image_reports(&newer).await);
            let result = match (a.ok().and_then(|r| r.sbom), b.ok().and_then(|r| r.sbom)) {
                (Some(a), Some(b)) => Some(package_diff(&a.packages, &b.packages)),
                _ => None,
            };
            if !diff.is_disposed() {
                diff.set(Some(result));
            }
        });
    }
    let (older_sec, newer_sec) = (older.clone(), newer.clone());
    let vulnerabilities = move || {
        store.image_security.with(|m| match (m.get(&older_sec), m.get(&newer_sec)) {
            (Some(a), Some(b)) if a.scanned() && b.scanned() => Some(severity_delta(a.combined, b.combined)),
            _ => None,
        })
    };
    let days_left = ((point.expires - now()) as f64 / 86400.0).ceil().max(0.0) as i64;
    let (compare_a, compare_b) = (older.clone(), newer.clone());
    let action = point.clone();
    let state = if point.rolled_back {
        format!("Rolled back to {} · the newer {} is kept", short_id(&point.current_id), short_id(&point.previous_id))
    } else {
        format!("Pulled {} · replaced {}", fmt::ago_unix(point.created), short_id(&point.previous_id))
    };
    view! {
        <div class="upd-rb" class:rolled=point.rolled_back>
            <div class="upd-rb-head">
                <Icon name="history" size=16/>
                <span class="names"><strong>{point.reference.clone()}</strong><span>{state}</span></span>
                <span class="upd-rb-ids" title="Older → newer">
                    <span class="chip">{short_id(&older)}</span><Icon name="arrow-up" size=12/><span class="chip tone-violet">{short_id(&newer)}</span>
                </span>
                <span class="faint upd-rb-left" title=format!("Kept until {}", date(point.expires))>
                    {match days_left { 0 => "expires today".to_string(), 1 => "1 day left".to_string(), n => format!("{n} days left") }}
                </span>
                <span style="flex:1"></span>
                <button class="btn ghost sm" title="Compare the two images' layers and files" on:click=move |_| store.open_image_comparison(compare_a.clone(), compare_b.clone())>
                    <Icon name="layers" size=14/>"Compare"
                </button>
                <button class="btn sm" on:click=move |_| roll_back(store, action.clone())>
                    <Icon name="history" size=14/>{if point.rolled_back { "Use newer image" } else { "Roll back" }}
                </button>
            </div>
            <div class="upd-rb-body">
                <div class="upd-rb-col">
                    <span class="upd-rb-label">"Packages"</span>
                    {move || match diff.get() {
                        None => view! { <span class="faint">"Reading the SBOMs…"</span> }.into_any(),
                        Some(None) => view! { <span class="faint">"Generate an SBOM of both images (Syft, in the image's Security tab) to see which packages changed."</span> }.into_any(),
                        Some(Some(d)) if d.is_empty() => view! { <span class="muted">"No package changed."</span> }.into_any(),
                        Some(Some(d)) => {
                            let summary = format!("{} changed · {} added · {} removed", d.changed.len(), d.added.len(), d.removed.len());
                            let shown: Vec<_> = d.changed.iter().take(6).cloned().collect();
                            let more = d.changed.len().saturating_sub(shown.len());
                            view! {
                                <span class="muted">{summary}</span>
                                <ul class="upd-pkg-list">
                                    {shown.into_iter().map(|(name, a, b)| view! {
                                        <li><strong>{name}</strong>" "<span class="faint">{a}</span>" → "<span>{b}</span></li>
                                    }).collect_view()}
                                    {(more > 0).then(|| view! { <li class="faint">{format!("and {more} more")}</li> })}
                                </ul>
                            }.into_any()
                        }
                    }}
                </div>
                <div class="upd-rb-col">
                    <span class="upd-rb-label">"Vulnerabilities"</span>
                    {move || match vulnerabilities() {
                        None => view! { <span class="faint">"Scan both images with Trivy or Grype to compare their findings."</span> }.into_any(),
                        Some(list) if list.is_empty() => view! { <span class="muted">"No known issues in either image."</span> }.into_any(),
                        Some(list) => view! {
                            <div class="upd-deltas">
                                {list.into_iter().map(|(label, class, a, b)| {
                                    let trend = if b < a { "better" } else if b > a { "worse" } else { "" };
                                    view! {
                                        <span class=format!("upd-delta {class} {trend}")>
                                            <i class="sev-dot"></i>{label}" "<span class="num">{a}</span>" → "<strong class="num">{b}</strong>
                                        </span>
                                    }
                                }).collect_view()}
                            </div>
                        }.into_any(),
                    }}
                </div>
            </div>
        </div>
    }
}

#[component]
fn SignerList() -> impl IntoView {
    let store = expect_context::<Store>();
    let signers = expect_context::<Signers>();
    let add = move |keyless: bool| {
        signers.form.set(Some(SignerForm { keyless, ..Default::default() }));
    };
    let remove = move |index: usize| {
        let mut list = signers.list.get_untracked();
        if index >= list.len() {
            return;
        }
        let name = list.remove(index).name;
        store.confirm(format!("Stop trusting {name}?"), "Its signatures show as Signed instead of Verified.", "Remove", true, move || {
            signers.save(store, list.clone());
        });
    };
    view! {
        <div class="card upd-card" id="trusted-signers" tabindex="-1">
            <div class="card-head">
                <h3>"Trusted signers"<span class="count">{move || signers.list.with(|l| l.len())}</span></h3>
                <span class="row-actions pinned upd-head-actions">
                    <button class="btn sm" disabled=move || !signers.loaded.get() on:click=move |_| add(true)><Icon name="plus" size=14/>"Keyless identity"</button>
                    <button class="btn sm" disabled=move || !signers.loaded.get() on:click=move |_| add(false)><Icon name="key" size=14/>"Public key"</button>
                </span>
            </div>
            <p class="field-hint">
                "A valid Cosign signature from a trusted signer shows as Verified. Keyless signatures are checked against the Sigstore public-good Fulcio and Rekor roots built into this version, key signatures against the public keys here. Images signed only with Sigstore bundles (OCI referrers) show as Not verifiable."
            </p>
            <Show when=move || signers.form.with(Option::is_some)><SignerEditor/></Show>
            {move || {
                if !signers.loaded.get() {
                    return view! { <p class="muted">"Signers cannot be changed until the saved list is loaded."</p> }.into_any();
                }
                let list = signers.list.get();
                if list.is_empty() {
                    return view! { <p class="muted">"No trusted signers yet. Signed images show who signed them; choose Trust… to add that signer."</p> }.into_any();
                }
                view! {
                    <div class="table-wrap" role="region" aria-label="Trusted signers" tabindex="0">
                    <table class="table compact upd-signers">
                        <thead><tr><th>"Name"</th><th>"Repositories"</th><th>"Trusts"</th><th></th></tr></thead>
                        <tbody>
                            {list.into_iter().enumerate().map(|(index, s)| {
                                let trusts = if s.keyless() {
                                    view! { <span class="names"><span class="mono">{s.identity.clone()}</span><span class="faint">{s.issuer.clone()}</span></span> }.into_any()
                                } else {
                                    view! { <span class="badge"><Icon name="key" size=12/>"Public key"</span> }.into_any()
                                };
                                let edit = s.clone();
                                view! {
                                    <tr class="row">
                                        <td><strong>{s.name.clone()}</strong></td>
                                        <td class="mono">{if s.scope.is_empty() { "All repositories".to_string() } else { format!("{}/*", s.scope.trim_end_matches('/')) }}</td>
                                        <td>{trusts}</td>
                                        <td class="right">
                                            <button class="btn ghost icon-only sm" title="Edit" on:click=move |_| signers.form.set(Some(SignerForm {
                                                keyless: edit.keyless(), signer: edit.clone(), index: Some(index), error: String::new(),
                                            }))><Icon name="edit" size=14/></button>
                                            <button class="btn ghost icon-only sm" title="Remove" on:click=move |_| remove(index)><Icon name="trash" size=14/></button>
                                        </td>
                                    </tr>
                                }
                            }).collect_view()}
                        </tbody>
                    </table>
                    </div>
                }.into_any()
            }}
        </div>
    }
}

#[component]
fn SignerEditor() -> impl IntoView {
    let store = expect_context::<Store>();
    let signers = expect_context::<Signers>();
    let form = signers.form;
    let edit = move |change: &dyn Fn(&mut TrustedSigner)| form.update(|f| if let Some(f) = f { change(&mut f.signer) });
    let field = move |read: fn(&TrustedSigner) -> String| move || form.with(|f| f.as_ref().map(|f| read(&f.signer)).unwrap_or_default());
    let keyless = move || form.with(|f| f.as_ref().is_some_and(|f| f.keyless));
    let save = move || {
        let Some(f) = form.get_untracked() else { return };
        let mut signer = f.signer.clone();
        signer.name = signer.name.trim().to_string();
        signer.scope = signer.scope.trim().to_string();
        if f.keyless {
            signer.public_key.clear();
            signer.identity = signer.identity.trim().to_string();
            signer.issuer = signer.issuer.trim().to_string();
        } else {
            signer.identity.clear();
            signer.issuer.clear();
        }
        if let Err(e) = signer.validate() {
            form.update(|f| if let Some(f) = f { f.error = e });
            return;
        }
        let mut list = signers.list.get_untracked();
        match f.index {
            Some(i) if i < list.len() => list[i] = signer,
            _ => list.push(signer),
        }
        signers.save(store, list);
    };
    view! {
        <div class="upd-editor">
            <div class="form-grid">
                <label class="field">
                    <span class="field-label">"Name"</span>
                    <input class="input" placeholder="Our release pipeline" prop:value=field(|s| s.name.clone())
                        on:input=move |ev| { let v = event_target_value(&ev); edit(&|s| s.name = v.clone()) }/>
                </label>
                <label class="field">
                    <span class="field-label">"Repositories"</span>
                    <input class="input mono" placeholder="ghcr.io/acme/  (empty: all)" spellcheck="false" prop:value=field(|s| s.scope.clone())
                        on:input=move |ev| { let v = event_target_value(&ev); edit(&|s| s.scope = v.clone()) }/>
                </label>
                <Show when=keyless fallback=move || view! {
                    <label class="field span-2">
                        <span class="field-label">"Public key (cosign.pub)"</span>
                        <textarea class="input area mono" rows=5 spellcheck="false" placeholder="-----BEGIN PUBLIC KEY-----\n…\n-----END PUBLIC KEY-----"
                            prop:value=field(|s| s.public_key.clone())
                            on:input=move |ev| { let v = event_target_value(&ev); edit(&|s| s.public_key = v.clone()) }></textarea>
                        <span class="field-hint">"ECDSA P-256 or P-384, RSA or Ed25519, in PEM."</span>
                    </label>
                }>
                    <label class="field">
                        <span class="field-label">"Identity"</span>
                        <input class="input mono" placeholder="https://github.com/acme/app/.github/workflows/*" spellcheck="false"
                            prop:value=field(|s| s.identity.clone())
                            on:input=move |ev| { let v = event_target_value(&ev); edit(&|s| s.identity = v.clone()) }/>
                        <span class="field-hint">"An e-mail address or URI from the signing certificate. A trailing * matches a prefix."</span>
                    </label>
                    <label class="field">
                        <span class="field-label">"Issuer"</span>
                        <input class="input mono" placeholder="https://token.actions.githubusercontent.com" spellcheck="false"
                            prop:value=field(|s| s.issuer.clone())
                            on:input=move |ev| { let v = event_target_value(&ev); edit(&|s| s.issuer = v.clone()) }/>
                        <span class="field-hint">"The OIDC issuer that vouched for the identity."</span>
                    </label>
                </Show>
            </div>
            {move || form.with(|f| f.as_ref().map(|f| f.error.clone())).filter(|e| !e.is_empty()).map(|e| view! { <div class="form-error" role="alert">{e}</div> })}
            <div class="reg-line">
                <span style="flex:1"></span>
                <button class="btn ghost sm" on:click=move |_| form.set(None)>"Cancel"</button>
                <button class="btn primary sm" disabled=move || !signers.loaded.get() || signers.saving.get() on:click=move |_| save()>
                    {move || if signers.saving.get() { "Saving…" } else { "Save signer" }}
                </button>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, version: &str) -> SbomPackage {
        SbomPackage { name: name.into(), version: version.into(), package_type: "apk".into(), purl: String::new() }
    }

    #[test]
    fn package_diff_lists_what_a_pull_changed() {
        let older = [pkg("musl", "1.2.5-r9"), pkg("zlib", "1.3.1-r1"), pkg("busybox", "1.37.0-r12")];
        let newer = [pkg("musl", "1.2.5-r10"), pkg("zlib", "1.3.1-r1"), pkg("libssl3", "3.5.1-r0")];
        let diff = package_diff(&older, &newer);
        assert_eq!(diff.changed, vec![("musl".to_string(), "1.2.5-r9".to_string(), "1.2.5-r10".to_string())]);
        assert_eq!(diff.added, vec!["libssl3 3.5.1-r0"]);
        assert_eq!(diff.removed, vec!["busybox 1.37.0-r12"]);
        assert!(package_diff(&older, &older).is_empty());
    }

    #[test]
    fn severity_delta_keeps_what_changed_or_remains() {
        let older = SeverityCounts { critical: 2, high: 5, medium: 0, low: 1, other: 3 };
        let newer = SeverityCounts { critical: 0, high: 5, medium: 0, low: 0, other: 0 };
        let labels: Vec<_> = severity_delta(older, newer).into_iter().map(|(l, _, a, b)| (l, a, b)).collect();
        assert_eq!(labels, vec![("Critical", 2, 0), ("High", 5, 5), ("Low", 1, 0)]);
    }

    #[test]
    fn a_check_is_summed_up_in_one_line() {
        let row = |state| ImageUpdate { state, ..Default::default() };
        assert_eq!(check_summary(&[row(UpdateState::Current)]).1, "Every image is up to date with its registry.");
        assert!(matches!(check_summary(&[row(UpdateState::Unknown)]).0, ToastKind::Info));
        assert!(matches!(check_summary(&[]).0, ToastKind::Info));
        assert_eq!(check_summary(&[row(UpdateState::Available), row(UpdateState::Failed)]).1, "1 image has an update. One registry could not be asked.");
        assert_eq!(short_digest("sha256:0123456789abcdef"), "0123456789ab");
    }
}
