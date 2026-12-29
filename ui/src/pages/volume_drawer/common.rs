//! Pieces the drawer tabs and the dialogs share: formatting, badges, and the pickers for how containers are handled
//! while a copy is made, how an archive is protected and where a backup goes.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};

static ROW_ID: AtomicU32 = AtomicU32::new(1);

fn next_id() -> u32 {
    ROW_ID.fetch_add(1, Ordering::Relaxed)
}

// ---------------------------------------------------------------- pure helpers

/// "in 3 h" for something due `diff_secs` from now.
pub fn until_label(diff_secs: i64) -> String {
    match diff_secs {
        d if d <= 0 => "due now".to_string(),
        d if d < 60 => "in under a minute".to_string(),
        d if d < 3600 => format!("in {} min", d / 60),
        d if d < 86_400 => format!("in {} h", d / 3600),
        d => format!("in {} d", d / 86_400),
    }
}

/// The preset intervals of a schedule, in hours.
pub const EVERY_PRESETS: [(u32, &str); 5] = [(1, "Every hour"), (6, "Every 6 hours"), (12, "Every 12 hours"), (24, "Every day"), (168, "Every week")];

pub fn size_text(size: Option<u64>) -> String {
    size.map(|b| fmt::bytes_si(b as f64)).unwrap_or_else(|| "—".to_string())
}

/// A save point's own size, or else the size of its volume in the engine's disk report.
pub fn savepoint_size(point: &SavePoint, volumes: &[VolumeSummary]) -> Option<u64> {
    point.size.or_else(|| volumes.iter().find(|v| v.name == point.volume).and_then(|v| v.size))
}

/// What a backup occupies: "1.2 MB (3.4 MB raw)" when compression made it smaller.
pub fn backup_size(backup: &BackupRecord) -> String {
    if backup.raw_bytes > 0 && backup.raw_bytes != backup.bytes {
        format!("{} ({} raw)", fmt::bytes_si(backup.bytes as f64), fmt::bytes_si(backup.raw_bytes as f64))
    } else {
        fmt::bytes_si(backup.bytes as f64)
    }
}

pub fn encryption_label(kind: EncryptionKind) -> &'static str {
    match kind {
        EncryptionKind::None => "Not encrypted",
        EncryptionKind::Passphrase => "Passphrase",
        EncryptionKind::Recipient => "Public key",
    }
}

/// Where the copies of a backup are.
pub fn backup_where(backup: &BackupRecord) -> String {
    match (backup.local, backup.registry.trim()) {
        (true, "") => "Backup folder".to_string(),
        (true, registry) => format!("Backup folder and {registry}"),
        (false, "") => "Nowhere (the copy is gone)".to_string(),
        (false, registry) => format!("{registry} (registry only)"),
    }
}

pub fn is_age_file(path: &str) -> bool {
    path.trim().to_ascii_lowercase().ends_with(".age")
}

pub fn file_name(path: &str) -> String {
    path.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or(path).to_string()
}

/// A short explanation of how a copy was made.
pub fn capture_note(capture: &CaptureInfo) -> String {
    let who = if capture.containers.is_empty() { String::new() } else { format!(": {}", capture.containers.join(", ")) };
    match capture.consistency {
        Consistency::Live => "Live copy: files may be half written.".to_string(),
        Consistency::Paused if capture.flushed => format!("Containers were paused after their flush commands ran{who}"),
        Consistency::Paused => format!("Containers were paused without a successful flush command for every writer{who}"),
        Consistency::Stopped => format!("Containers were stopped for capture{who}"),
        Consistency::Idle => "No active Docker writer was detected.".to_string(),
    }
}

/// Checks the name of a volume to create and returns it trimmed.
pub fn check_new_volume_name(name: &str, existing: &[String]) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Give the new volume a name.".to_string());
    }
    if !valid_object_name(name) || name.len() > 200 {
        return Err("Use 2 to 200 letters, digits and _ . - starting with a letter or digit.".to_string());
    }
    if is_save_point_volume(name) {
        return Err("This name is reserved for save points. Choose another one.".to_string());
    }
    if existing.iter().any(|e| e == name) {
        return Err(format!("A volume called {name} exists already. Choose another name."));
    }
    Ok(name.to_string())
}

/// Passphrases are chosen twice and are at least 8 characters long.
pub fn check_passphrase(passphrase: &str, confirm: &str) -> Result<(), String> {
    if passphrase.chars().count() < 8 {
        return Err("A passphrase needs at least 8 characters.".to_string());
    }
    if passphrase != confirm {
        return Err("The two passphrases are different.".to_string());
    }
    Ok(())
}

/// Writers that must be dealt with before a restore, including frozen processes.
pub fn writers(users: &[VolumeUser]) -> Vec<&VolumeUser> {
    users.iter().filter(|u| u.writer()).collect()
}

pub fn describe_user(user: &VolumeUser) -> String {
    let mut parts = vec![user.state.clone()];
    if user.read_only {
        parts.push("read-only mount".to_string());
    }
    format!("{} ({})", user.name, parts.join(", "))
}

pub fn now_secs() -> i64 {
    (fmt::now_ms() / 1000.0) as i64
}

pub fn datetime(ts: i64) -> String {
    js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ts as f64 * 1000.0))
        .to_locale_string("default", &wasm_bindgen::JsValue::UNDEFINED)
        .as_string()
        .unwrap_or_default()
}

// ---------------------------------------------------------------- small views

/// "3h ago", with the full date as the tooltip.
pub fn when(ts: i64) -> impl IntoView {
    view! { <span title=datetime(ts)>{fmt::ago_unix(ts)}</span> }
}

/// How a copy was made: amber for a live copy or paused without a flush, green when applications can start from it.
pub fn capture_badge(capture: &CaptureInfo) -> impl IntoView {
    let class = if capture.application_consistent() { "badge ok" } else { "badge warn" };
    view! { <span class=class title=capture_note(capture)>{capture.label()}</span> }
}

pub fn note(tone: &'static str, icon: &'static str, text: impl IntoView + 'static) -> impl IntoView {
    view! { <div class=format!("vd-note {tone}")><Icon name=icon size=15/><span>{text}</span></div> }
}

/// The containers that use a volume. `None` while they are being read.
pub type Users = RwSignal<Option<Result<Vec<VolumeUser>, String>>>;

pub fn load_users(volume: String) -> Users {
    let users: Users = RwSignal::new(None);
    leptos::task::spawn_local(async move {
        users.try_set(Some(api::volume_users(&volume).await));
    });
    users
}

pub fn close_dialog(store: Store) {
    store.volume_dialog.set(None);
}

/// Sends a request that starts a job. The dialog closes when the backend accepted it (the job takes over from there)
/// and shows the refusal otherwise.
pub fn submit_job(store: Store, busy: RwSignal<bool>, error: RwSignal<Option<String>>, start: impl Future<Output = Result<String, String>> + 'static) {
    busy.set(true);
    error.set(None);
    let scope = store.engine_scope();
    leptos::task::spawn_local(async move {
        if store.engine_scope() != scope {
            return;
        }
        match start.await {
            Ok(_) => {
                if !busy.is_disposed() && store.engine_scope() == scope {
                    store.volume_dialog.set(None);
                }
            }
            Err(e) => {
                if error.is_disposed() {
                    store.toast(ToastKind::Bad, format!("Cannot start volume operation: {e}"));
                } else {
                    error.set(Some(e));
                }
                busy.try_set(false);
            }
        }
    });
}

/// The window of a dialog. The body and the buttons go in as `modal-body pad` and `modal-actions pad`.
#[component]
pub fn DialogFrame(title: String, #[prop(optional)] narrow: bool, children: Children) -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="modal-wrap" on:click=move |_| close_dialog(store)>
            <div class=if narrow { "modal mid narrow" } else { "modal mid" } on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>{title}</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close_dialog(store)><Icon name="x" size=18/></button>
                </div>
                {children()}
            </div>
        </div>
    }
}

#[component]
pub fn FormError(error: RwSignal<Option<String>>) -> impl IntoView {
    move || error.get().map(|e| view! { <div class="form-error">{e}</div> })
}

/// Cancel and the button that sends the dialog.
#[component]
pub fn DialogActions(
    label: &'static str,
    working: &'static str,
    busy: RwSignal<bool>,
    on_submit: Callback<()>,
    #[prop(optional)] danger: bool,
    #[prop(optional, into)] disabled: Option<Signal<bool>>,
) -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="modal-actions pad">
            <button class="btn" on:click=move |_| close_dialog(store)>"Cancel"</button>
            <button class=if danger { "btn danger" } else { "btn primary" } disabled=move || busy.get() || disabled.is_some_and(|d| d.get()) on:click=move |_| on_submit.run(())>
                {move || if busy.get() { working } else { label }}
            </button>
        </div>
    }
}

#[component]
pub fn Spinner(#[prop(optional, into)] label: String) -> impl IntoView {
    view! { <span class="vd-loading"><span class="spin-dot"></span>{label}</span> }
}

// ---------------------------------------------------------------- containers while copying

#[derive(Clone, Copy)]
pub struct HookRow {
    id: u32,
    container: RwSignal<String>,
    before: RwSignal<String>,
    after: RwSignal<String>,
}

impl HookRow {
    fn new(hook: &QuiesceHook) -> Self {
        Self { id: next_id(), container: RwSignal::new(hook.container.clone()), before: RwSignal::new(hook.before.clone()), after: RwSignal::new(hook.after.clone()) }
    }

    fn hook(&self) -> QuiesceHook {
        QuiesceHook { container: self.container.get_untracked().trim().to_string(), before: self.before.get_untracked().trim().to_string(), after: self.after.get_untracked().trim().to_string() }
    }
}

/// What the user chose about the containers that use a volume.
#[derive(Clone, Copy)]
pub struct QuiesceState {
    pub mode: RwSignal<QuiesceMode>,
    hooks: RwSignal<Vec<HookRow>>,
}

impl QuiesceState {
    pub fn new(spec: &QuiesceSpec) -> Self {
        Self { mode: RwSignal::new(spec.mode), hooks: RwSignal::new(spec.hooks.iter().map(HookRow::new).collect()) }
    }

    /// The request part; rows left completely empty are dropped.
    pub fn spec(&self) -> QuiesceSpec {
        let hooks = self.hooks.with_untracked(|rows| rows.iter().map(HookRow::hook).filter(|h| !(h.container.is_empty() && h.before.is_empty() && h.after.is_empty())).collect());
        QuiesceSpec { mode: self.mode.get_untracked(), hooks }
    }

    pub fn checked(&self) -> Result<QuiesceSpec, String> {
        let spec = self.spec();
        spec.validate()?;
        Ok(spec)
    }
}

const QUIESCE_CHOICES: [(QuiesceMode, &str, &str); 3] = [
    (QuiesceMode::None, "Keep running (live copy)", "Nothing is interrupted. Files that are being written can end up half written in the copy."),
    (QuiesceMode::Pause, "Pause containers that write to the volume", "Writers are frozen with their memory intact. Pausing does not flush application buffers."),
    (QuiesceMode::Stop, "Stop containers that write to the volume and start them again", "Docker gives writers 30 seconds to shut down. Paused and auto-remove writers must be handled manually."),
];

/// Asks what happens to the containers that use `volume` while it is copied.
#[component]
pub fn QuiescePicker(state: QuiesceState, volume: String) -> impl IntoView {
    let users = load_users(volume);
    let more = RwSignal::new(state.hooks.with_untracked(|h| !h.is_empty()));
    let list_id = format!("vd-users-{}", next_id());

    let users_note = move || match users.get() {
        None => view! { <Spinner label="Looking for containers that use this volume…"/> }.into_any(),
        Some(Err(e)) => note("warn", "alert", format!("Cannot list the containers that use this volume: {e}")).into_any(),
        Some(Ok(list)) if list.is_empty() => note("info", "info", "No Docker container uses this volume. Check for other writers before copying.").into_any(),
        Some(Ok(list)) => view! {
            <div class="vd-users">
                <span class="faint">"Containers using this volume: "</span>
                {list.iter().map(|u| view! { <span class="chip">{describe_user(u)}</span> }).collect_view()}
                <p class="field-hint">"Containers that only mount it read-only are never touched."</p>
            </div>
        }
        .into_any(),
    };
    let container_names = move || users.with(|u| u.as_ref().and_then(|r| r.as_ref().ok()).map(|l| l.iter().map(|u| u.name.clone()).collect::<Vec<_>>()).unwrap_or_default());

    view! {
        <div class="field vd-quiesce">
            <label class="field-label">"Containers during capture"</label>
            <div class="choice-list" role="radiogroup">
                {QUIESCE_CHOICES.into_iter().map(|(mode, title, detail)| view! {
                    <label class="choice" class:on=move || state.mode.get() == mode>
                        <input type="radio" name="vd-quiesce" prop:checked=move || state.mode.get() == mode on:change=move |_| state.mode.set(mode)/>
                        <span class="names">
                            <strong>{title}</strong>
                            <span class="faint">{detail}</span>
                        </span>
                    </label>
                }).collect_view()}
            </div>
            {users_note}
            {move || (state.mode.get() != QuiesceMode::None).then(|| view! {
                <p class="field-hint">"On supported local volumes, the built-in engine resumes writers as soon as it takes a Btrfs snapshot. Otherwise they resume after the copy."</p>
            })}
            {move || (state.mode.get() == QuiesceMode::None).then(|| note("warn", "alert", "Live copy: files may be half written. Applications may need to repair them when they start from this copy."))}
            <button class="more-toggle" class:open=move || more.get() on:click=move |_| more.update(|m| *m = !*m)>
                {move || view! { <Icon name=if more.get() { "chevron-down" } else { "chevron-right" } size=15/> }}
                "Application-consistent workflow"
                <span class="faint">"flush commands before and after"</span>
            </button>
            {move || more.get().then(|| {
                let list_id = list_id.clone();
                view! {
                    <div class="more-box">
                        <p class="field-hint">"Flush each writer before pausing or stopping it. After-commands run when writers resume, which can be before copying finishes. A failed before-command cancels the copy but cannot undo commands already run."</p>
                        <datalist id=list_id.clone()>
                            {move || container_names().into_iter().map(|n| view! { <option value=n></option> }).collect_view()}
                        </datalist>
                        <For each=move || state.hooks.get() key=|row| row.id children=move |row| view! {
                            <div class="vd-hook">
                                <input class="input" placeholder="Container" list=list_id.clone() prop:value=move || row.container.get() on:input=move |ev| row.container.set(event_target_value(&ev))/>
                                <input class="input mono" placeholder="Before: redis-cli save" prop:value=move || row.before.get() on:input=move |ev| row.before.set(event_target_value(&ev))/>
                                <input class="input mono" placeholder="After (optional)" prop:value=move || row.after.get() on:input=move |ev| row.after.set(event_target_value(&ev))/>
                                <button class="btn ghost icon-only sm" title="Remove" on:click=move |_| state.hooks.update(|rows| rows.retain(|r| r.id != row.id))><Icon name="x" size=14/></button>
                            </div>
                        }/>
                        <button class="btn sm" on:click=move |_| state.hooks.update(|rows| rows.push(HookRow::new(&QuiesceHook::default())))><Icon name="plus" size=14/>"Add a command"</button>
                    </div>
                }
            })}
        </div>
    }
}

// ---------------------------------------------------------------- encryption and destination

/// The age public key of a backup, with a button that makes a key pair. The secret key is shown once and kept only in
/// `secret_key`, which the owner of the dialog wipes when it closes.
#[component]
pub fn RecipientField(recipient: RwSignal<String>, secret_key: RwSignal<Option<Secret>>, #[prop(optional, into)] hint: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let working = RwSignal::new(false);
    let generate = move |_| {
        working.set(true);
        leptos::task::spawn_local(async move {
            match api::volume_keypair().await {
                Ok(pair) => {
                    recipient.try_set(pair.recipient);
                    secret_key.try_set(Some(pair.identity));
                }
                Err(e) => store.toast(ToastKind::Bad, e),
            }
            working.try_set(false);
        });
    };
    view! {
        <div class="field">
            <label class="field-label">"Public key (age recipient)"</label>
            <div class="vd-inline">
                <input class="input mono" placeholder="age1…" spellcheck="false" prop:value=move || recipient.get() on:input=move |ev| recipient.set(event_target_value(&ev))/>
                <button class="btn" disabled=move || working.get() on:click=generate><Icon name="shield" size=15/>"Generate key"</button>
            </div>
            <p class="field-hint">{if hint.is_empty() { "Only the owner of the matching secret key can open the archive.".to_string() } else { hint }}</p>
            {move || secret_key.get().map(|key| {
                let shown = key.expose().to_string();
                let copy = shown.clone();
                view! {
                    <div class="vd-secret">
                        <div class="vd-secret-head"><Icon name="shield" size=15/><strong>"Secret key: shown only once"</strong></div>
                        <code class="mono">{shown}</code>
                        <div class="vd-secret-actions">
                            <button class="btn sm" on:click=move |_| { api::copy_text(&copy); store.toast(ToastKind::Info, "Secret key copied"); }><Icon name="copy" size=14/>"Copy"</button>
                            <button class="btn sm ghost" on:click=move |_| secret_key.set(None)>"I have saved it"</button>
                        </div>
                        <p class="field-hint">"Store it somewhere safe, such as a password manager. Container Desktop does not keep it, and without it nothing encrypted for the public key above can be opened."</p>
                    </div>
                }
            })}
        </div>
    }
}

/// What the user chose to protect an archive.
#[derive(Clone, Copy)]
pub struct EncryptionState {
    pub kind: RwSignal<EncryptionKind>,
    passphrase: RwSignal<String>,
    confirm: RwSignal<String>,
    pub recipient: RwSignal<String>,
    pub secret_key: RwSignal<Option<Secret>>,
}

impl EncryptionState {
    pub fn new() -> Self {
        Self {
            kind: RwSignal::new(EncryptionKind::None),
            passphrase: RwSignal::new(String::new()),
            confirm: RwSignal::new(String::new()),
            recipient: RwSignal::new(String::new()),
            secret_key: RwSignal::new(None),
        }
    }

    pub fn spec(&self) -> Result<EncryptionSpec, String> {
        let spec = match self.kind.get_untracked() {
            EncryptionKind::None => EncryptionSpec::None,
            EncryptionKind::Passphrase => {
                let passphrase = self.passphrase.get_untracked();
                check_passphrase(&passphrase, &self.confirm.get_untracked())?;
                EncryptionSpec::Passphrase { passphrase: Secret::new(passphrase) }
            }
            EncryptionKind::Recipient => EncryptionSpec::Recipient { recipient: self.recipient.get_untracked().trim().to_string() },
        };
        spec.validate()?;
        Ok(spec)
    }

    /// Forgets every secret. Called when the dialog goes away.
    pub fn wipe(&self) {
        self.passphrase.try_set(String::new());
        self.confirm.try_set(String::new());
        self.secret_key.try_set(None);
    }
}

#[component]
pub fn EncryptionPicker(state: EncryptionState, #[prop(default = true)] passphrase: bool) -> impl IntoView {
    let options: &[(EncryptionKind, &str)] = if passphrase {
        &[(EncryptionKind::None, "None"), (EncryptionKind::Passphrase, "Passphrase"), (EncryptionKind::Recipient, "Public key")]
    } else {
        &[(EncryptionKind::None, "None"), (EncryptionKind::Recipient, "Public key")]
    };
    view! {
        <div class="field">
            <label class="field-label">"Encryption"</label>
            <div class="seg">
                {options.iter().map(|(kind, label)| {
                    let kind = *kind;
                    view! { <button class=move || if state.kind.get() == kind { "on" } else { "" } on:click=move |_| state.kind.set(kind)>{*label}</button> }
                }).collect_view()}
            </div>
            {move || match state.kind.get() {
                EncryptionKind::None => view! { <p class="field-hint">"Anyone who can read the archive can read the data in it."</p> }.into_any(),
                EncryptionKind::Passphrase => view! {
                    <div class="vd-stack">
                        <input class="input" type="password" autocomplete="new-password" placeholder="Passphrase (at least 8 characters)" prop:value=move || state.passphrase.get() on:input=move |ev| state.passphrase.set(event_target_value(&ev))/>
                        <input class="input" type="password" autocomplete="new-password" placeholder="Repeat the passphrase" prop:value=move || state.confirm.get() on:input=move |ev| state.confirm.set(event_target_value(&ev))/>
                        <p class="field-hint">"Encrypted with age. Container Desktop does not store the passphrase: if it is lost, the archive cannot be opened."</p>
                    </div>
                }.into_any(),
                EncryptionKind::Recipient => view! { <RecipientField recipient=state.recipient secret_key=state.secret_key/> }.into_any(),
            }}
        </div>
    }
}

#[component]
pub fn CompressionPicker(value: RwSignal<BackupCompression>) -> impl IntoView {
    view! {
        <div class="field">
            <label class="field-label">"Compression"</label>
            <div class="seg">
                <button class=move || if value.get() == BackupCompression::Gzip { "on" } else { "" } on:click=move |_| value.set(BackupCompression::Gzip)>"gzip (smaller)"</button>
                <button class=move || if value.get() == BackupCompression::None { "on" } else { "" } on:click=move |_| value.set(BackupCompression::None)>"None (faster)"</button>
            </div>
        </div>
    }
}

#[derive(Clone, Copy)]
pub struct TargetState {
    pub local: RwSignal<bool>,
    pub registry: RwSignal<String>,
}

impl TargetState {
    pub fn new(target: &BackupTarget) -> Self {
        Self { local: RwSignal::new(target.local), registry: RwSignal::new(target.registry.clone()) }
    }

    pub fn checked(&self) -> Result<BackupTarget, String> {
        let target = BackupTarget { local: self.local.get_untracked(), registry: self.registry.get_untracked().trim().to_string() };
        target.validate()?;
        Ok(target)
    }
}

#[component]
pub fn TargetPicker(state: TargetState) -> impl IntoView {
    view! {
        <div class="field">
            <label class="field-label">"Where the backup goes"</label>
            <div class="check-row">
                <label class="check">
                    <input type="checkbox" prop:checked=move || state.local.get() on:change=move |ev| state.local.set(event_target_checked(&ev))/>
                    <span><strong>"Backup folder"</strong>" on this computer"</span>
                </label>
            </div>
            <input class="input mono" placeholder="Registry repository, for example ghcr.io/me/volume-backups (optional)" spellcheck="false" prop:value=move || state.registry.get() on:input=move |ev| state.registry.set(event_target_value(&ev))/>
            <p class="field-hint">"Uses access configured in Images → Registries. Retention never deletes registry copies."</p>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_times_read_naturally() {
        assert_eq!(until_label(-5), "due now");
        assert_eq!(until_label(30), "in under a minute");
        assert_eq!(until_label(5 * 60), "in 5 min");
        assert_eq!(until_label(3 * 3600 + 10), "in 3 h");
        assert_eq!(until_label(2 * 86_400), "in 2 d");
    }

    #[test]
    fn a_save_point_without_its_own_size_borrows_the_volume_size() {
        let volumes = vec![VolumeSummary { name: "cdsp-0123456789abcdef".to_string(), size: Some(4096), ..Default::default() }];
        let mut point = SavePoint { volume: "cdsp-0123456789abcdef".to_string(), ..Default::default() };
        assert_eq!(savepoint_size(&point, &volumes), Some(4096));
        point.size = Some(10);
        assert_eq!(savepoint_size(&point, &volumes), Some(10));
        point.volume = "gone".to_string();
        point.size = None;
        assert_eq!(savepoint_size(&point, &volumes), None);
        assert_eq!(size_text(None), "—");
    }

    #[test]
    fn backups_say_where_they_are() {
        let mut b = BackupRecord { local: true, ..Default::default() };
        assert_eq!(backup_where(&b), "Backup folder");
        b.registry = "ghcr.io/me/backups:data".to_string();
        assert_eq!(backup_where(&b), "Backup folder and ghcr.io/me/backups:data");
        b.local = false;
        assert_eq!(backup_where(&b), "ghcr.io/me/backups:data (registry only)");
        b.bytes = 1000;
        b.raw_bytes = 3000;
        assert_eq!(backup_size(&b), "1.00 kB (3.00 kB raw)");
    }

    #[test]
    fn a_live_copy_is_called_half_written_and_a_flush_makes_a_pause_consistent() {
        let live = CaptureInfo::default();
        assert!(capture_note(&live).contains("half written"));
        let paused = CaptureInfo { consistency: Consistency::Paused, flushed: true, containers: vec!["db".to_string()] };
        assert!(paused.application_consistent());
        assert!(capture_note(&paused).ends_with(": db"));
    }

    #[test]
    fn names_of_new_volumes_are_checked_like_the_engine_does() {
        let existing = vec!["data".to_string()];
        assert_eq!(check_new_volume_name("  data-copy ", &existing), Ok("data-copy".to_string()));
        assert!(check_new_volume_name("", &existing).is_err());
        assert!(check_new_volume_name("-data", &existing).is_err());
        assert!(check_new_volume_name("my data", &existing).is_err());
        assert!(check_new_volume_name("data", &existing).unwrap_err().contains("exists already"));
        assert!(check_new_volume_name("cdsp-0123456789abcdef", &existing).unwrap_err().contains("reserved"));
    }

    #[test]
    fn passphrases_are_long_enough_and_typed_twice() {
        assert!(check_passphrase("short", "short").is_err());
        assert!(check_passphrase("long enough", "long enougx").unwrap_err().contains("different"));
        assert!(check_passphrase("long enough", "long enough").is_ok());
    }

    #[test]
    fn restore_includes_restarting_and_paused_writers_but_not_read_only_mounts() {
        let user = |name: &str, running: bool, read_only: bool| VolumeUser { name: name.to_string(), running, read_only, state: "running".to_string(), ..Default::default() };
        let users = vec![
            user("web", true, false),
            user("backup", true, true),
            VolumeUser { state: "exited".into(), ..user("old", false, false) },
            VolumeUser { state: "restarting".into(), ..user("worker", false, false) },
            VolumeUser { state: "paused".into(), ..user("db", false, false) },
        ];
        let names: Vec<_> = writers(&users).iter().map(|u| u.name.clone()).collect();
        assert_eq!(names, ["web", "worker", "db"]);
        assert_eq!(describe_user(&users[1]), "backup (running, read-only mount)");
    }

    #[test]
    fn file_names_and_age_files() {
        assert_eq!(file_name("C:\\Users\\me\\Downloads\\data.tar.gz.age"), "data.tar.gz.age");
        assert_eq!(file_name("/tmp/data.tar"), "data.tar");
        assert!(is_age_file("C:\\x\\DATA.TAR.GZ.AGE"));
        assert!(!is_age_file("data.tar.gz"));
    }
}
