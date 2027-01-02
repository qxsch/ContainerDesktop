//! Global application state, shared through Leptos context.

use crate::fmt;
use cd_models::sandbox::{CredentialSuggestion, Credentials};
use cd_models::*;
use leptos::prelude::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const HISTORY_LEN: usize = 120;
pub const DEFAULT_DRAWER_WIDTH: f64 = 640.0;
pub const MIN_DRAWER_WIDTH: f64 = 420.0;

/// One deletion of [`Store::delete_many`], started only when its turn comes.
pub type Job = Pin<Box<dyn Future<Output = Result<(), String>>>>;

pub fn job(f: impl Future<Output = Result<(), String>> + 'static) -> Job {
    Box::pin(f)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Page {
    Overview,
    Containers,
    Compose,
    Images,
    Security,
    Volumes,
    Networks,
    Identities,
    Builds,
    Kubernetes,
    Diagnostics,
    Mcp,
    Agents,
    Sandboxes,
    Profiles,
    SandboxCredentials,
    SandboxLogs,
    Resources,
    Settings,
}

/// The tabs of the Images page.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ImagesView {
    Local,
    Updates,
    Registries,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OpKind {
    /// An action on a running Compose project.
    Compose,
    /// docker compose up of a file.
    Deploy,
    Build,
}

/// A CLI operation the app started: its output arrives while it runs, so pages can show it live and pick it up again
/// after navigating away.
#[derive(Clone)]
pub struct Operation {
    pub id: String,
    pub kind: OpKind,
    /// The Compose project, or what the build produces.
    pub subject: String,
    pub title: String,
    pub started: f64,
    pub lines: ArcRwSignal<Vec<String>>,
    pub done: ArcRwSignal<Option<OperationResult>>,
    pub dismissed: ArcRwSignal<bool>,
}

impl Operation {
    pub fn running(&self) -> bool {
        self.done.with(|d| d.is_none())
    }
}

/// What the file browser dialog is showing (containers and images use their drawers instead).
#[derive(Clone, PartialEq, Debug)]
pub enum FilesSubject {
    Volume(String),
}

/// What a restore starts from. The dialog also serves imports, where the file may or may not be encrypted.
#[derive(Clone, PartialEq, Debug)]
pub struct RestoreIntent {
    pub source: RestoreSource,
    /// How the dialog names the source, such as "Save point of shop_pgdata".
    pub label: String,
    /// The volume the source came from; it is the suggested target.
    pub volume: String,
    /// The archive is age encrypted, so the dialog asks for the passphrase or secret key.
    pub encrypted: bool,
    /// A file picked on the Volumes page. Whether it is encrypted shows only when it is read.
    pub import: bool,
    /// The dialog offers a new volume only (cloning a save point), not Replace or Merge.
    pub only_new: bool,
}

/// The dialogs of volume recovery. One is open at a time, and Escape closes it.
#[derive(Clone, PartialEq, Debug)]
pub enum VolumeDialog {
    Clone(String),
    SavePoint(String),
    Export(String),
    Backup(String),
    Restore(RestoreIntent),
    /// The save points of volumes that were deleted.
    Orphans,
    Backups,
}

/// An SBOM or a vulnerability scan that runs for an image. It goes on when the image drawer closes.
#[derive(Clone, PartialEq, Debug)]
pub struct ScanJob {
    pub image_id: String,
    /// "syft", "trivy" or "grype".
    pub tool: &'static str,
    /// What it is doing now, for the progress line.
    pub phase: String,
    /// Waits for another scanner of the same image to finish first.
    pub queued: bool,
}

/// Images scanned one after another from the Security page.
#[derive(Clone, PartialEq, Debug)]
pub struct ScanQueue {
    pub tool: &'static str,
    pub total: usize,
    pub done: usize,
    pub failed: usize,
    /// The image being scanned now.
    pub current: String,
    /// Asked to stop after the current image.
    pub stop: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Theme {
    Dark,
    Light,
    System,
}

impl Theme {
    pub fn key(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
            Theme::System => "system",
        }
    }
    pub fn from_key(k: &str) -> Theme {
        match k {
            "light" => Theme::Light,
            "system" => Theme::System,
            _ => Theme::Dark,
        }
    }
}

pub struct Accent {
    pub name: &'static str,
    pub a: &'static str,
    pub b: &'static str,
    pub a_rgb: &'static str,
    pub b_rgb: &'static str,
}

pub const ACCENTS: [Accent; 6] = [
    Accent { name: "Aurora", a: "#22d3ee", b: "#7c5cff", a_rgb: "34, 211, 238", b_rgb: "124, 92, 255" },
    Accent { name: "Emerald", a: "#34d399", b: "#22d3ee", a_rgb: "52, 211, 153", b_rgb: "34, 211, 238" },
    Accent { name: "Sunset", a: "#fb923c", b: "#f43f5e", a_rgb: "251, 146, 60", b_rgb: "244, 63, 94" },
    Accent { name: "Orchid", a: "#c084fc", b: "#6366f1", a_rgb: "192, 132, 252", b_rgb: "99, 102, 241" },
    Accent { name: "Lime", a: "#a3e635", b: "#22c55e", a_rgb: "163, 230, 53", b_rgb: "34, 197, 94" },
    Accent { name: "Slate", a: "#94a3b8", b: "#64748b", a_rgb: "148, 163, 184", b_rgb: "100, 116, 139" },
];

#[derive(Clone, Copy, Default, Debug)]
pub struct Point {
    pub cpu: f64,
    pub mem: f64,
    pub rx: f64,
    pub tx: f64,
    pub rd: f64,
    pub wr: f64,
}

/// Rolling per-second history of the last `HISTORY_LEN` stats samples.
#[derive(Clone, Default)]
pub struct History {
    pub totals: VecDeque<Point>,
    pub per: HashMap<String, VecDeque<Point>>,
}

impl History {
    pub fn push(&mut self, snap: &StatsSnapshot) {
        let live: HashSet<&str> = snap.containers.iter().map(|c| c.id.as_str()).collect();
        self.per.retain(|id, _| live.contains(id.as_str()));

        let mut total = Point::default();
        for c in &snap.containers {
            let p = Point {
                cpu: c.cpu_percent,
                mem: c.mem_usage as f64,
                rx: c.net_rx_bps,
                tx: c.net_tx_bps,
                rd: c.blk_read_bps,
                wr: c.blk_write_bps,
            };
            total.cpu += p.cpu;
            total.mem += p.mem;
            total.rx += p.rx;
            total.tx += p.tx;
            total.rd += p.rd;
            total.wr += p.wr;
            let q = self.per.entry(c.id.clone()).or_default();
            q.push_back(p);
            while q.len() > HISTORY_LEN {
                q.pop_front();
            }
        }
        self.totals.push_back(total);
        while self.totals.len() > HISTORY_LEN {
            self.totals.pop_front();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ToastKind {
    Ok,
    Bad,
    Info,
}

#[derive(Clone, PartialEq)]
pub struct Toast {
    pub id: u64,
    pub kind: ToastKind,
    pub text: String,
}

/// What a dialog runs when it is confirmed. A plain closure, not a reactive `Callback`: a dialog is opened from an
/// event handler, which runs in the owner of the view holding the button, so a `Callback` made there is disposed as
/// soon as that view re-renders (a status refresh while the dialog is open) and confirming would panic.
pub type Action<T = ()> = Arc<dyn Fn(T) + Send + Sync>;

#[derive(Clone)]
pub struct Confirm {
    pub title: String,
    pub message: String,
    /// Names of the things an action applies to, listed under the message.
    pub items: Vec<String>,
    pub label: String,
    pub danger: bool,
    pub on_confirm: Action,
    /// Ways to do it, one of them picked in the dialog. When there are any, the picked one's label, danger
    /// and action replace the ones above.
    pub choices: Vec<Choice>,
}

/// One way to carry out what a [`Confirm`] asks about.
#[derive(Clone)]
pub struct Choice {
    pub title: String,
    pub detail: String,
    pub label: String,
    pub danger: bool,
    pub on_confirm: Action,
}

impl Choice {
    pub fn new(
        title: impl Into<String>,
        detail: impl Into<String>,
        label: impl Into<String>,
        danger: bool,
        on_confirm: impl Fn() + Send + Sync + 'static,
    ) -> Choice {
        Choice { title: title.into(), detail: detail.into(), label: label.into(), danger, on_confirm: Arc::new(move |_| on_confirm()) }
    }
}

#[derive(Clone)]
pub struct Prompt {
    pub title: String,
    pub label: String,
    pub value: String,
    pub confirm: String,
    pub on_submit: Action<String>,
}

/// Opens the New volume dialog. A dialog that asks for a volume gets the name of the one made.
#[derive(Clone, Default)]
pub struct VolumeTarget {
    pub on_created: Option<Callback<String>>,
}

#[derive(Clone)]
pub enum ContainerDialog {
    New(String),
    Menu { container: ContainerSummary, x: i32, y: i32 },
    Edit { source: ContainerTemplate, duplicate: bool },
}

#[derive(Clone, Copy)]
pub struct Store {
    pub page: RwSignal<Page>,
    pub mcp_project: RwSignal<String>,
    pub mcp_pending: RwSignal<usize>,
    /// The full edition runs sandboxes; the UI-only one hides them. Off until the backend says otherwise.
    pub sandbox_supported: RwSignal<bool>,
    /// What the host offers as credentials, as of the last time a page or an editor asked.
    pub credentials: RwSignal<Option<Credentials>>,
    /// The names that the editors offer where a rule takes a credential.
    pub credential_names: RwSignal<Vec<CredentialSuggestion>>,
    pub prompt: RwSignal<Option<Prompt>>,
    pub status: RwSignal<EngineStatus>,
    pub containers: RwSignal<Vec<ContainerSummary>>,
    pub containers_loaded: RwSignal<bool>,
    pub images: RwSignal<Vec<ImageSummary>>,
    pub images_loaded: RwSignal<bool>,
    pub networks: RwSignal<Vec<NetworkSummary>>,
    pub networks_loaded: RwSignal<bool>,
    pub topology: RwSignal<Option<ResourceGraph>>,
    pub disk: RwSignal<Option<DiskUsage>>,
    pub builders: RwSignal<Option<BuildersReport>>,
    pub contexts: RwSignal<Vec<ContextInfo>>,
    pub stats: RwSignal<HashMap<String, ContainerStats>>,
    /// Connection counts of the latest connections sample, by container id.
    pub connections: RwSignal<HashMap<String, ConnectionCounts>>,
    /// Why connections cannot be sampled at the moment.
    pub connections_error: RwSignal<Option<String>>,
    /// When connections were sampled last, so open views can refresh their details.
    pub connections_at: RwSignal<i64>,
    pub history: RwSignal<History>,
    pub events: RwSignal<Vec<EngineEvent>>,
    pub toasts: RwSignal<Vec<Toast>>,
    pub confirm: RwSignal<Option<Confirm>>,
    pub drawer: RwSignal<Option<String>>,
    /// Tab the container drawer should open on ("terminal", "files"), consumed when it opens.
    pub drawer_tab: RwSignal<Option<&'static str>>,
    pub drawer_width: RwSignal<f64>,
    pub files: RwSignal<Option<FilesSubject>>,
    /// Tab the volume drawer should open on ("files", "savepoints", "backups", "schedule"), consumed when it opens.
    pub volume_drawer_tab: RwSignal<Option<&'static str>>,
    pub volume_dialog: RwSignal<Option<VolumeDialog>>,
    /// Volume jobs the backend knows, newest first. They go on when the window is elsewhere.
    pub volume_jobs: RwSignal<Vec<VolumeJob>>,
    /// Counts the volume jobs that finished, so lists of save points and backups know when to load again.
    pub volume_rev: RwSignal<u64>,
    /// Every save point, once loaded.
    pub volume_savepoints: RwSignal<Option<Result<Vec<SavePoint>, String>>>,
    /// The image whose drawer is open.
    pub image_drawer: RwSignal<Option<String>>,
    /// Tab the image drawer should open on ("files", "packages", "vulnerabilities"), consumed when it opens.
    pub image_drawer_tab: RwSignal<Option<&'static str>>,
    pub image_compare_with: RwSignal<String>,
    /// What is known about the security of each scanned image, by image ID.
    pub image_security: RwSignal<HashMap<String, ImageSecurity>>,
    /// The full SBOM and scans of images whose drawer was opened, by image ID.
    pub image_reports: RwSignal<HashMap<String, ImageReports>>,
    pub scan_jobs: RwSignal<Vec<ScanJob>>,
    pub scan_queue: RwSignal<Option<ScanQueue>>,
    /// The Security page's roll-up of every kept report.
    pub security: RwSignal<Option<SecurityOverview>>,
    pub network_detail: RwSignal<Option<String>>,
    /// The network whose topology dialog is open.
    pub network_topology: RwSignal<Option<String>>,
    pub network_create: RwSignal<bool>,
    pub identities: RwSignal<Option<cd_models::IdentitiesStatus>>,
    pub identity_add: RwSignal<bool>,
    pub container_create: RwSignal<Option<ContainerDialog>>,
    pub volume_create: RwSignal<Option<VolumeTarget>>,
    /// Only the current dialog's request can update its progress. Hidden jobs keep running.
    pub pull: crate::data::PullSignal,
    /// Scanners being downloaded, by name.
    pub tool_installs: RwSignal<std::collections::HashMap<String, ToolInstallProgress>>,
    pub compose: RwSignal<Option<Vec<ComposeProject>>>,
    pub compose_selected: RwSignal<Option<String>>,
    pub compose_deploy: RwSignal<bool>,
    pub ops: RwSignal<Vec<Operation>>,
    pub builds: RwSignal<Option<Vec<BuildRecord>>>,
    /// The New build dialog, filled in for a rebuild.
    pub build_dialog: RwSignal<Option<BuildSpec>>,
    /// Azure site-to-site connections of Docker networks.
    pub s2s: RwSignal<S2sStatus>,
    /// The network whose Azure dialog (connect, or manage when connected) is open.
    pub azure_network: RwSignal<Option<String>>,
    pub rd: RwSignal<RdStatus>,
    pub kube: RwSignal<KubeStatus>,
    pub kube_overview: RwSignal<Option<KubeOverview>>,
    pub wsl: RwSignal<Option<WslResources>>,
    pub prefs: RwSignal<AppPrefs>,
    /// The window is in the tray and live statistics are paused, so periodic refreshes skip too.
    pub stats_paused: RwSignal<bool>,
    pub theme: RwSignal<Theme>,
    pub accent: RwSignal<usize>,
    pub collapsed: RwSignal<bool>,
    pub busy: RwSignal<HashSet<String>>,
    pub refresh_tick: RwSignal<u64>,
    pub force: RwSignal<bool>,
    pub context_pref: RwSignal<String>,
    pub update: RwSignal<UpdateStatus>,
    pub update_open: RwSignal<bool>,
    /// The check whose update the user put off with "Later"; the next check shows it again.
    pub update_later: RwSignal<Option<i64>>,
    /// Full edition: the dialog that raises the data disk's limit is open.
    pub disk_grow: RwSignal<bool>,
    /// The data disk warning the user closed; a different one shows again.
    pub disk_warning_hidden: RwSignal<Option<String>>,
    /// The command palette (Ctrl+K) is open.
    pub palette: RwSignal<bool>,
    /// The keyboard shortcuts help is open.
    pub shortcuts: RwSignal<bool>,
    pub single_keys: RwSignal<bool>,
    pub push_image: RwSignal<Option<ImageSummary>>,
    pub images_view: RwSignal<ImagesView>,
    /// The last comparison of local tags with their registries.
    pub image_updates: RwSignal<Vec<ImageUpdate>>,
    /// A check for updates is running.
    pub image_updates_busy: RwSignal<bool>,
    /// Cosign checks by repository and digest, valid only for this signer policy.
    pub signer_generation: RwSignal<u64>,
    pub image_signatures: RwSignal<HashMap<String, SignatureCheck>>,
    /// Repository/digest pairs whose signatures are being verified.
    pub image_verifying: RwSignal<HashSet<String>>,
    /// Images kept for a week after a pull replaced them, to roll back to.
    pub image_rollbacks: RwSignal<Vec<RollbackPoint>>,
}

fn storage() -> Option<web_sys::Storage> {
    web_sys::window()?.local_storage().ok().flatten()
}

pub fn load_pref(key: &str) -> Option<String> {
    storage()?.get_item(key).ok().flatten()
}

pub fn save_pref(key: &str, value: &str) {
    if let Some(s) = storage() {
        let _ = s.set_item(key, value);
    }
}

static TOAST_ID: AtomicU64 = AtomicU64::new(1);

impl Store {
    pub fn new() -> Self {
        let theme = load_pref("cd.theme").map(|k| Theme::from_key(&k)).unwrap_or(Theme::Dark);
        let accent = load_pref("cd.accent").and_then(|a| a.parse().ok()).unwrap_or(0usize);
        let collapsed = load_pref("cd.collapsed").map(|v| v == "1").unwrap_or(false);
        let page = match load_pref("cd.page").as_deref() {
            Some("containers") => Page::Containers,
            Some("compose") => Page::Compose,
            Some("images") => Page::Images,
            Some("security") => Page::Security,
            Some("volumes") => Page::Volumes,
            Some("networks") => Page::Networks,
            Some("identities") => Page::Identities,
            Some("builds") => Page::Builds,
            Some("kubernetes") => Page::Kubernetes,
            Some("diagnostics") => Page::Diagnostics,
            Some("mcp") => Page::Mcp,
            Some("agents") => Page::Agents,
            Some("sandboxes") => Page::Sandboxes,
            Some("profiles") => Page::Profiles,
            Some("sandbox-credentials") => Page::SandboxCredentials,
            Some("sandbox-logs") => Page::SandboxLogs,
            Some("resources") => Page::Resources,
            Some("settings") => Page::Settings,
            _ => Page::Overview,
        };
        Store {
            page: RwSignal::new(page),
            mcp_project: RwSignal::new(String::new()),
            mcp_pending: RwSignal::new(0),
            sandbox_supported: RwSignal::new(false),
            credentials: RwSignal::new(None),
            credential_names: RwSignal::new(Vec::new()),
            prompt: RwSignal::new(None),
            status: RwSignal::new(EngineStatus::default()),
            containers: RwSignal::new(Vec::new()),
            containers_loaded: RwSignal::new(false),
            images: RwSignal::new(Vec::new()),
            images_loaded: RwSignal::new(false),
            networks: RwSignal::new(Vec::new()),
            networks_loaded: RwSignal::new(false),
            topology: RwSignal::new(None),
            disk: RwSignal::new(None),
            builders: RwSignal::new(None),
            contexts: RwSignal::new(Vec::new()),
            stats: RwSignal::new(HashMap::new()),
            connections: RwSignal::new(HashMap::new()),
            connections_error: RwSignal::new(None),
            connections_at: RwSignal::new(0),
            history: RwSignal::new(History::default()),
            events: RwSignal::new(Vec::new()),
            toasts: RwSignal::new(Vec::new()),
            confirm: RwSignal::new(None),
            drawer: RwSignal::new(None),
            drawer_tab: RwSignal::new(None),
            drawer_width: RwSignal::new(load_pref("cd.drawer_w").and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_DRAWER_WIDTH)),
            files: RwSignal::new(None),
            volume_drawer_tab: RwSignal::new(None),
            volume_dialog: RwSignal::new(None),
            volume_jobs: RwSignal::new(Vec::new()),
            volume_rev: RwSignal::new(0),
            volume_savepoints: RwSignal::new(None),
            image_drawer: RwSignal::new(None),
            image_drawer_tab: RwSignal::new(None),
            image_compare_with: RwSignal::new(String::new()),
            image_security: RwSignal::new(HashMap::new()),
            image_reports: RwSignal::new(HashMap::new()),
            scan_jobs: RwSignal::new(Vec::new()),
            scan_queue: RwSignal::new(None),
            security: RwSignal::new(None),
            network_detail: RwSignal::new(None),
            network_topology: RwSignal::new(None),
            network_create: RwSignal::new(false),
            identities: RwSignal::new(None),
            identity_add: RwSignal::new(false),
            container_create: RwSignal::new(None),
            volume_create: RwSignal::new(None),
            pull: RwSignal::new((0, None)),
            tool_installs: RwSignal::new(Default::default()),
            compose: RwSignal::new(None),
            compose_selected: RwSignal::new(load_pref("cd.compose").filter(|p| !p.is_empty())),
            compose_deploy: RwSignal::new(false),
            ops: RwSignal::new(Vec::new()),
            builds: RwSignal::new(None),
            build_dialog: RwSignal::new(None),
            s2s: RwSignal::new(S2sStatus::default()),
            azure_network: RwSignal::new(None),
            rd: RwSignal::new(RdStatus::default()),
            kube: RwSignal::new(KubeStatus::default()),
            kube_overview: RwSignal::new(None),
            wsl: RwSignal::new(None),
            prefs: RwSignal::new(AppPrefs::default()),
            stats_paused: RwSignal::new(false),
            theme: RwSignal::new(theme),
            accent: RwSignal::new(accent.min(ACCENTS.len() - 1)),
            collapsed: RwSignal::new(collapsed),
            busy: RwSignal::new(HashSet::new()),
            refresh_tick: RwSignal::new(0),
            force: RwSignal::new(false),
            context_pref: RwSignal::new(load_pref("cd.context").unwrap_or_default()),
            update: RwSignal::new(UpdateStatus::default()),
            update_open: RwSignal::new(false),
            update_later: RwSignal::new(None),
            disk_grow: RwSignal::new(false),
            disk_warning_hidden: RwSignal::new(None),
            palette: RwSignal::new(false),
            shortcuts: RwSignal::new(false),
            single_keys: RwSignal::new(load_pref("cd.singleKeys").as_deref() != Some("off")),
            push_image: RwSignal::new(None),
            images_view: RwSignal::new(ImagesView::Local),
            image_updates: RwSignal::new(Vec::new()),
            image_updates_busy: RwSignal::new(false),
            signer_generation: RwSignal::new(0),
            image_signatures: RwSignal::new(HashMap::new()),
            image_verifying: RwSignal::new(HashSet::new()),
            image_rollbacks: RwSignal::new(Vec::new()),
        }
    }

    /// Opens the Images page on one of its tabs.
    pub fn go_images(&self, view: ImagesView) {
        self.images_view.set(view);
        self.go(Page::Images);
    }

    pub fn go(&self, page: Page) {
        self.page.set(page);
        let key = match page {
            Page::Overview => "overview",
            Page::Containers => "containers",
            Page::Compose => "compose",
            Page::Images => "images",
            Page::Security => "security",
            Page::Volumes => "volumes",
            Page::Networks => "networks",
            Page::Identities => "identities",
            Page::Builds => "builds",
            Page::Kubernetes => "kubernetes",
            Page::Diagnostics => "diagnostics",
            Page::Mcp => "mcp",
            Page::Agents => "agents",
            Page::Sandboxes => "sandboxes",
            Page::Profiles => "profiles",
            Page::SandboxCredentials => "sandbox-credentials",
            Page::SandboxLogs => "sandbox-logs",
            Page::Resources => "resources",
            Page::Settings => "settings",
        };
        save_pref("cd.page", key);
    }

    /// Opens the volume drawer, optionally on a specific tab.
    pub fn open_volume(&self, name: String, tab: Option<&'static str>) {
        self.volume_drawer_tab.set(tab);
        self.files.set(Some(FilesSubject::Volume(name)));
    }

    /// Opens the container drawer, optionally on a specific tab.
    pub fn open_container(&self, id: String, tab: Option<&'static str>) {
        self.image_drawer.set(None);
        self.drawer_tab.set(tab);
        self.drawer.set(Some(id));
    }

    /// Opens the image drawer, optionally on a specific tab.
    pub fn open_image(&self, id: String, tab: Option<&'static str>) {
        self.drawer.set(None);
        self.image_compare_with.set(String::new());
        self.image_drawer_tab.set(tab);
        self.image_drawer.set(Some(id));
    }

    pub fn open_image_comparison(&self, base: String, target: String) {
        self.open_image(base, Some("compare"));
        self.image_compare_with.set(target);
    }

    /// Whether `tool` is running for the image (any tool when `tool` is empty).
    pub fn scanning(&self, image_id: &str, tool: &str) -> bool {
        self.scan_jobs.with(|jobs| jobs.iter().any(|j| j.image_id == image_id && (tool.is_empty() || j.tool == tool)))
    }

    pub fn toast(&self, kind: ToastKind, text: impl Into<String>) {
        let id = TOAST_ID.fetch_add(1, Ordering::Relaxed);
        self.toasts.update(|t| t.push(Toast { id, kind, text: text.into() }));
        let toasts = self.toasts;
        set_timeout(move || toasts.update(|t| t.retain(|x| x.id != id)), Duration::from_millis(4500));
    }

    /// Closes the New container dialog. A request that is still pulling its image goes on without it.
    pub fn close_container_dialog(&self) {
        if self.pull.with_untracked(|(_, p)| p.as_ref().is_some_and(|p| !p.done)) {
            self.toast(ToastKind::Info, "Still pulling the image. The operation continues in the background.");
        }
        self.pull.set((0, None));
        self.container_create.set(None);
    }

    pub fn confirm(
        &self,
        title: impl Into<String>,
        message: impl Into<String>,
        label: impl Into<String>,
        danger: bool,
        on_confirm: impl Fn() + Send + Sync + 'static,
    ) {
        self.confirm_list(title, message, Vec::new(), label, danger, on_confirm);
    }

    /// Like [`Store::confirm`], listing the names of everything the action applies to.
    pub fn confirm_list(
        &self,
        title: impl Into<String>,
        message: impl Into<String>,
        items: Vec<String>,
        label: impl Into<String>,
        danger: bool,
        on_confirm: impl Fn() + Send + Sync + 'static,
    ) {
        self.confirm.set(Some(Confirm {
            title: title.into(),
            message: message.into(),
            items,
            label: label.into(),
            danger,
            on_confirm: Arc::new(move |_| on_confirm()),
            choices: Vec::new(),
        }));
    }

    /// Asks which of several ways to carry something out; the first choice is picked to begin with.
    pub fn choose(&self, title: impl Into<String>, message: impl Into<String>, choices: Vec<Choice>) {
        let Some(first) = choices.first().cloned() else { return };
        self.confirm.set(Some(Confirm {
            title: title.into(),
            message: message.into(),
            items: Vec::new(),
            label: first.label,
            danger: first.danger,
            on_confirm: first.on_confirm,
            choices,
        }));
    }

    /// Snapshot for asynchronous views and batches. The preference can change before the next status event.
    pub fn engine_scope(&self) -> (String, String, String) {
        self.status.with_untracked(|s| (s.context.clone(), s.endpoint.clone(), self.context_pref.get_untracked()))
    }

    /// Deletes several things one after another, marking each busy until it is done, then reports
    /// once: how many went, and why the first that could not be deleted stayed. `jobs` holds the
    /// busy key, the name to report and the deletion of each.
    pub fn delete_many(&self, noun: &'static str, jobs: Vec<(String, String, Job)>) {
        let store = *self;
        let total = jobs.len();
        let source = store.engine_scope();
        store.busy.update(|b| b.extend(jobs.iter().map(|j| j.0.clone())));
        leptos::task::spawn_local(async move {
            let mut failed: Vec<(String, String)> = Vec::new();
            for (key, name, job) in jobs {
                let same_engine = store.engine_scope() == source;
                let result = if same_engine { job.await } else { Err("Engine changed; deletion skipped.".into()) };
                store.busy.update(|b| {
                    b.remove(&key);
                });
                match result {
                    Ok(()) => {
                        if store.engine_scope() == source && store.drawer.get_untracked().as_deref() == Some(key.as_str()) {
                            store.drawer.set(None);
                        }
                    }
                    Err(e) => failed.push((name, e)),
                }
            }
            let deleted = total - failed.len();
            match failed.split_first() {
                None => store.toast(ToastKind::Ok, format!("Deleted {}", fmt::count(deleted as u64, noun))),
                Some(((name, e), rest)) => {
                    let more = if rest.is_empty() { String::new() } else { format!(" ({} more could not be deleted)", rest.len()) };
                    let head = if deleted == 0 { String::new() } else { format!("Deleted {deleted} of {total}. ") };
                    store.toast(ToastKind::Bad, format!("{head}Could not delete {name}: {e}{more}"));
                }
            }
            store.reload();
        });
    }

    /// Asks for a line of text (new folder name, replica count, …).
    pub fn prompt(
        &self,
        title: impl Into<String>,
        label: impl Into<String>,
        value: impl Into<String>,
        confirm: impl Into<String>,
        on_submit: impl Fn(String) + Send + Sync + 'static,
    ) {
        self.prompt.set(Some(Prompt {
            title: title.into(),
            label: label.into(),
            value: value.into(),
            confirm: confirm.into(),
            on_submit: Arc::new(on_submit),
        }));
    }

    /// Re-fetch whatever the current page needs.
    pub fn reload(&self) {
        self.force.set(true);
        self.refresh_tick.update(|t| *t += 1);
    }

    pub fn soft_reload(&self) {
        self.refresh_tick.update(|t| *t += 1);
    }

    pub fn connected(&self) -> bool {
        self.status.with(|s| s.connected)
    }

    /// Names (especially volume names) can refer to different resources on different engines.
    pub fn clear_engine_views(&self) {
        self.confirm.set(None);
        self.prompt.set(None);
        self.drawer.set(None);
        self.image_drawer.set(None);
        self.image_compare_with.set(String::new());
        if let Some(ops) = crate::pages::image_ops::current() {
            ops.clear_engine_views();
        }
        self.image_updates.set(Vec::new());
        self.push_image.set(None);
        self.palette.set(false);
        self.image_rollbacks.set(Vec::new());
        self.files.set(None);
        self.volume_dialog.set(None);
        self.volume_drawer_tab.set(None);
        self.volume_jobs.set(Vec::new());
        self.volume_savepoints.set(None);
        self.volume_rev.update(|n| *n += 1);
        self.container_create.set(None);
        self.pull.set((0, None));
        self.volume_create.set(None);
        self.network_detail.set(None);
        self.network_topology.set(None);
        self.network_create.set(false);
        self.identities.set(None);
        self.azure_network.set(None);
        self.compose_deploy.set(false);
        self.build_dialog.set(None);
        self.containers_loaded.set(false);
        self.images_loaded.set(false);
        self.networks_loaded.set(false);
        self.containers.set(Vec::new());
        self.images.set(Vec::new());
        self.networks.set(Vec::new());
        self.disk.set(None);
        self.compose.set(None);
        self.compose_selected.set(None);
        self.builders.set(None);
        self.kube.set(KubeStatus::default());
        self.kube_overview.set(None);
        self.topology.set(None);
        self.s2s.set(S2sStatus::default());
        self.connections.set(HashMap::new());
        self.connections_error.set(None);
        self.connections_at.set(0);
        self.scan_queue.update(|q| {
            if let Some(q) = q {
                q.stop = true;
            }
        });
        self.stats.set(HashMap::new());
        self.events.set(Vec::new());
        self.history.set(History::default());
    }

    /// Runs a mutation, toasts its outcome and refreshes the data.
    pub fn run(&self, fut: impl std::future::Future<Output = Result<String, String>> + 'static) {
        let store = *self;
        leptos::task::spawn_local(async move {
            match fut.await {
                Ok(message) if !message.is_empty() => store.toast(ToastKind::Ok, message),
                Ok(_) => {}
                Err(e) => store.toast(ToastKind::Bad, e),
            }
            store.reload();
        });
    }

    pub fn running_count(&self) -> usize {
        self.containers.with(|c| c.iter().filter(|c| c.is_running()).count())
    }

    pub fn container_action(&self, id: String, action: ContainerAction) {
        let store = *self;
        store.busy.update(|b| {
            b.insert(id.clone());
        });
        leptos::task::spawn_local(async move {
            let result = crate::api::container_action(&id, action).await;
            store.busy.update(|b| {
                b.remove(&id);
            });
            match result {
                Ok(()) => {
                    if action == ContainerAction::Remove {
                        store.toast(ToastKind::Ok, "Container removed");
                        if store.drawer.get_untracked().as_deref() == Some(id.as_str()) {
                            store.drawer.set(None);
                        }
                    }
                }
                Err(e) => store.toast(ToastKind::Bad, format!("Could not {}: {e}", action_verb(action))),
            }
            store.soft_reload();
        });
    }
}

pub fn action_verb(action: ContainerAction) -> &'static str {
    match action {
        ContainerAction::Start => "start the container",
        ContainerAction::Stop => "stop the container",
        ContainerAction::Restart => "restart the container",
        ContainerAction::Pause => "pause the container",
        ContainerAction::Unpause => "resume the container",
        ContainerAction::Kill => "kill the container",
        ContainerAction::Remove => "remove the container",
    }
}

/// "Container Desktop" (the full edition's own backend), "Rancher Desktop", "Docker Desktop" or plain "Docker Engine".
pub fn product(info: &EngineInfo) -> &'static str {
    let os = info.operating_system.to_lowercase();
    if os.contains("container desktop backend") || info.name == "container-desktop" {
        "Container Desktop"
    } else if os.contains("rancher") || info.name.to_lowercase().contains("rancher") {
        "Rancher Desktop"
    } else if os.contains("docker desktop") || info.name == "docker-desktop" {
        "Docker Desktop"
    } else {
        "Docker Engine"
    }
}
