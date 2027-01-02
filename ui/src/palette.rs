//! Keyboard-first use: the command palette (Ctrl+K) that reaches every page, action and resource, the shortcuts and
//! their help, and the focus handling that keeps the keyboard inside the dialog on top.

use crate::api;
use crate::components::*;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::sync::Arc;
use wasm_bindgen::prelude::Closure;
use wasm_bindgen::JsCast;

type Run = Arc<dyn Fn() + Send + Sync>;

/// One thing the palette can do.
#[derive(Clone)]
pub struct Command {
    pub group: &'static str,
    pub title: String,
    pub detail: String,
    pub icon: &'static str,
    /// More words it is found by: an image, a project, an ID.
    pub keywords: String,
    pub shortcut: Option<&'static str>,
    run: Run,
}

impl Command {
    fn new(group: &'static str, icon: &'static str, title: impl Into<String>, run: impl Fn() + Send + Sync + 'static) -> Self {
        Command { group, title: title.into(), detail: String::new(), icon, keywords: String::new(), shortcut: None, run: Arc::new(run) }
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail.into();
        self
    }

    fn keywords(mut self, keywords: impl Into<String>) -> Self {
        self.keywords = keywords.into();
        self
    }

    fn shortcut(mut self, keys: &'static str) -> Self {
        self.shortcut = Some(keys);
        self
    }
}

const GROUP_ORDER: [&str; 8] = ["Actions", "Go to", "Containers", "Compose", "Images", "Volumes", "Networks", "App"];
/// Results a group shows while searching, so one long list does not push the others away.
const PER_GROUP: usize = 8;
const MAX_RESULTS: usize = 60;

fn is_word_start(text: &str, at: usize) -> bool {
    at == 0 || text[..at].chars().next_back().is_some_and(|c| !c.is_alphanumeric())
}

/// The letters of `word` in order, starting at the start of a word of `text`: `shw` is in `shop-web`, `nginx` is not in
/// `engine proxy`.
fn subsequence(text: &str, word: &str) -> bool {
    let Some(first) = word.chars().next() else { return true };
    text.match_indices(first).any(|(at, _)| {
        let mut chars = text[at..].chars();
        is_word_start(text, at) && word.chars().all(|w| chars.any(|c| c == w))
    })
}

/// How well `query` matches a command: every word of the query must be found in the title or the keywords, in any
/// order. A match at the start of the title beats one at the start of a word, which beats one inside a word; letters
/// in order (`shw` for `shop-web`) match last. Higher is better, `None` is no match.
pub fn score(query: &str, title: &str, keywords: &str) -> Option<i32> {
    let title = title.to_lowercase();
    let keywords = keywords.to_lowercase();
    let mut total = 0;
    let mut words = 0;
    for word in query.split_whitespace() {
        let word = word.to_lowercase();
        let in_title = title.match_indices(word.as_str()).map(|(at, _)| at).collect::<Vec<_>>();
        let in_keywords = keywords.match_indices(word.as_str()).map(|(at, _)| at).collect::<Vec<_>>();
        total += if in_title.first() == Some(&0) {
            100
        } else if in_title.iter().any(|at| is_word_start(&title, *at)) {
            80
        } else if !in_title.is_empty() {
            55
        } else if in_keywords.iter().any(|at| is_word_start(&keywords, *at)) {
            45
        } else if !in_keywords.is_empty() {
            30
        } else if subsequence(&title, &word) {
            12
        } else {
            return None;
        };
        words += 1;
    }
    // Shorter titles first among equals: "Images" before "Images: Registries".
    Some(if words == 0 { 0 } else { total - (title.chars().count() as i32).min(80) / 4 })
}

/// The commands that match, grouped: the group with the best match first, each group's best first. Without a query
/// the actions and pages are listed in their own order, with a few running containers.
pub fn rank(commands: &[Command], query: &str) -> Vec<(usize, &'static str)> {
    let query = query.trim();
    let group_rank = |g: &str| GROUP_ORDER.iter().position(|x| *x == g).unwrap_or(GROUP_ORDER.len());
    if query.is_empty() {
        let mut shown: Vec<(usize, &'static str)> = Vec::new();
        for group in GROUP_ORDER {
            let limit = match group {
                "Actions" | "Go to" | "App" => usize::MAX,
                "Containers" => 6,
                _ => 0,
            };
            shown.extend(commands.iter().enumerate().filter(|(_, c)| c.group == group).take(limit).map(|(i, c)| (i, c.group)));
        }
        return shown;
    }
    let mut scored: Vec<(i32, usize)> = commands
        .iter()
        .enumerate()
        .filter_map(|(i, c)| score(query, &c.title, &format!("{} {} {}", c.keywords, c.detail, c.group)).map(|s| (s, i)))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut groups: Vec<(&'static str, i32, Vec<usize>)> = Vec::new();
    for (s, i) in scored {
        let group = commands[i].group;
        match groups.iter_mut().find(|g| g.0 == group) {
            Some(g) if g.2.len() < PER_GROUP => g.2.push(i),
            Some(_) => {}
            None => groups.push((group, s, vec![i])),
        }
    }
    groups.sort_by(|a, b| b.1.cmp(&a.1).then(group_rank(a.0).cmp(&group_rank(b.0))));
    groups.into_iter().flat_map(|(g, _, items)| items.into_iter().map(move |i| (i, g))).take(MAX_RESULTS).collect()
}

/// The modifier the platform uses for shortcuts.
pub fn mod_key() -> &'static str {
    if crate::platform::is_mac() { "⌘" } else { "Ctrl" }
}

fn page_commands(store: Store) -> Vec<Command> {
    let sandboxes = store.sandbox_supported.get_untracked();
    let mut pages = vec![
        (Page::Overview, "dashboard", "Overview", "g o", "home dashboard"),
        (Page::Containers, "box", "Containers", "g c", ""),
        (Page::Compose, "stack", "Compose", "g p", "projects stacks"),
        (Page::Images, "layers", "Images", "g i", "local"),
        (Page::Security, "shield", "Security", "", "vulnerabilities sbom trivy grype syft"),
        (Page::Volumes, "database", "Volumes", "g v", "backups save points"),
        (Page::Networks, "network", "Networks", "g n", "topology"),
        (Page::Identities, "key", "Identities", "", "managed identity azure"),
        (Page::Builds, "hammer", "Builds & cache", "g b", "buildx"),
        (Page::Kubernetes, "kube", "Kubernetes", "g k", "k3s helm cluster"),
        (Page::Diagnostics, "activity", "Diagnostics", "g d", "telemetry export"),
        (Page::Mcp, "plug", "MCP", "", "model context protocol automation"),
        (Page::Resources, "gauge", "Resources", "g r", "engine cpu memory disk backend"),
        (Page::Settings, "sliders", "Settings", "g s", "preferences registry mirrors proxy certificates theme"),
    ];
    if sandboxes {
        pages.extend([
            (Page::Agents, "terminal", "Sandbox agents", "", "cdsbx"),
            (Page::Sandboxes, "box", "Sandbox instances", "", "cdsbx microvm"),
            (Page::Profiles, "sliders", "Sandbox profiles", "", "cdsbx"),
            (Page::SandboxCredentials, "credential", "Sandbox credentials", "", "cdsbx secrets"),
            (Page::SandboxLogs, "list", "Sandbox logs", "", "cdsbx audit"),
        ]);
    }
    let mut list: Vec<Command> = pages
        .into_iter()
        .map(|(page, icon, title, keys, words)| {
            let c = Command::new("Go to", icon, title, move || store.go(page)).keywords(words);
            if keys.is_empty() { c } else { c.shortcut(keys) }
        })
        .collect();
    list.push(Command::new("Go to", "refresh", "Images: Updates", move || store.go_images(ImagesView::Updates)).keywords("digest signature cosign rollback").shortcut("g u"));
    list.push(Command::new("Go to", "globe", "Images: Registries", move || store.go_images(ImagesView::Registries)).keywords("browse remote push"));
    list
}

fn action_commands(store: Store) -> Vec<Command> {
    let ops = crate::pages::image_ops::current();
    let mut list = vec![
        Command::new("Actions", "plus", "New container…", move || store.container_create.set(Some(ContainerDialog::New(String::new())))).keywords("run create"),
    ];
    if let Some(ops) = ops {
        list.push(Command::new("Actions", "download", "Pull an image…", move || ops.open_pull("")).keywords("download docker pull"));
        list.push(Command::new("Actions", "upload", "Load images from a TAR archive…", move || ops.load(store)).keywords("import docker load"));
    }
    list.extend([
        Command::new("Actions", "refresh", "Check images for updates", move || {
            store.go_images(ImagesView::Updates);
            crate::pages::image_updates::check_all(store);
        })
        .keywords("digest newer registry"),
        Command::new("Actions", "rocket", "Deploy a compose file…", move || store.compose_deploy.set(true)).keywords("compose up"),
        Command::new("Actions", "hammer", "New build…", move || store.build_dialog.set(Some(BuildSpec::default()))).keywords("docker build buildx dockerfile"),
        Command::new("Actions", "database", "New volume…", move || store.volume_create.set(Some(VolumeTarget::default()))).keywords("create"),
        Command::new("Actions", "network", "Create network…", move || {
            store.go(Page::Networks);
            store.network_create.set(true);
        })
        .keywords("new bridge"),
        Command::new("Actions", "globe", "Engine proxy and certificates", move || {
            store.go(Page::Settings);
            scroll_to("engine-network");
        })
        .keywords("corporate http https no_proxy ca trust tls settings"),
    ]);
    let rd = store.rd.get_untracked();
    if rd.installed && rd.phase == RdPhase::Stopped {
        list.push(Command::new("Actions", "power", "Start the engine", move || start_engine(store)).keywords("backend"));
    }
    if rd.kind == BackendKind::Bundled && rd.phase == RdPhase::Running {
        list.push(Command::new("Actions", "power", "Stop the engine…", move || {
            store.confirm("Stop the backend?", "The container engine shuts down and every running container stops. Images, containers and volumes are kept.", "Stop", true, move || {
                leptos::task::spawn_local(async move {
                    if let Err(e) = api::rd_stop().await {
                        store.toast(ToastKind::Bad, e);
                    }
                });
            })
        })
        .keywords("backend shutdown"));
    }
    list
}

fn app_commands(store: Store) -> Vec<Command> {
    let light = store.theme.get_untracked() == Theme::Light;
    let collapsed = store.collapsed.get_untracked();
    vec![
        Command::new("App", if light { "moon" } else { "sun" }, if light { "Switch to the dark theme" } else { "Switch to the light theme" }, move || toggle_theme(store)).keywords("appearance colour color"),
        Command::new("App", "sidebar", if collapsed { "Expand the sidebar" } else { "Collapse the sidebar" }, move || toggle_sidebar(store)).shortcut("Ctrl B").keywords("navigation"),
        Command::new("App", "refresh", "Refresh this page", move || store.reload()).keywords("reload"),
        Command::new("App", "info", "Keyboard shortcuts", move || store.shortcuts.set(true)).shortcut("?").keywords("help keys accessibility"),
        Command::new("App", "download", "Check for app updates", move || crate::pages::update::check_now(store, RwSignal::new(false))).keywords("version release upgrade"),
    ]
}

fn container_commands(store: Store) -> Vec<Command> {
    let mut containers = store.containers.get_untracked();
    containers.sort_by_key(|c| (!c.is_running(), c.name.clone()));
    let mut list = Vec::new();
    for c in containers {
        let name = c.name.clone();
        let words = format!("{} {} {}", c.image, c.compose_project.clone().unwrap_or_default(), short_id(&c.id));
        let state = if c.is_running() { "running" } else { c.state.as_str() };
        let (id, logs, term, act) = (c.id.clone(), c.id.clone(), c.id.clone(), c.id.clone());
        list.push(Command::new("Containers", "box", name.clone(), move || store.open_container(id.clone(), None)).detail(format!("{state} · {}", c.image)).keywords(words.clone()));
        list.push(Command::new("Containers", "list", format!("Logs of {name}"), move || store.open_container(logs.clone(), Some("logs"))).keywords(words.clone()));
        if c.is_running() {
            list.push(Command::new("Containers", "terminal", format!("Terminal in {name}"), move || store.open_container(term.clone(), Some("terminal"))).keywords(format!("{words} shell exec")));
            let restart = act.clone();
            list.push(Command::new("Containers", "stop", format!("Stop {name}"), move || store.container_action(act.clone(), ContainerAction::Stop)).keywords(words.clone()));
            list.push(Command::new("Containers", "restart", format!("Restart {name}"), move || store.container_action(restart.clone(), ContainerAction::Restart)).keywords(words));
        } else {
            list.push(Command::new("Containers", "play", format!("Start {name}"), move || store.container_action(act.clone(), ContainerAction::Start)).keywords(words));
        }
    }
    let mut projects: Vec<String> = store.containers.with_untracked(|l| l.iter().filter(|c| !c.is_s2s).filter_map(|c| c.compose_project.clone()).collect());
    projects.sort();
    projects.dedup();
    for project in projects {
        let open = project.clone();
        list.push(Command::new("Compose", "stack", project.clone(), move || {
            store.compose_selected.set(Some(open.clone()));
            save_pref("cd.compose", &open);
            store.go(Page::Compose);
        }).detail("Compose project"));
    }
    list
}

#[derive(Clone, Default)]
struct Lists {
    images: Vec<ImageSummary>,
    volumes: Vec<VolumeSummary>,
    networks: Vec<NetworkSummary>,
}

fn resource_commands(store: Store, lists: &Lists) -> Vec<Command> {
    let mut list = Vec::new();
    for image in &lists.images {
        let label = image.repo_tags.first().cloned().unwrap_or_else(|| format!("<untagged> {}", short_id(&image.id)));
        let words = format!("{} {}", image.repo_tags.join(" "), short_id(&image.id));
        let id = image.id.clone();
        list.push(Command::new("Images", "layers", label.clone(), move || store.open_image(id.clone(), None)).detail(crate::fmt::bytes_si(image.size as f64)).keywords(words.clone()));
        if let Some(tag) = image.repo_tags.first().cloned() {
            list.push(Command::new("Images", "play", format!("Run {tag}…"), move || store.container_create.set(Some(ContainerDialog::New(tag.clone())))).keywords(words));
        }
    }
    for volume in &lists.volumes {
        let name = volume.name.clone();
        list.push(Command::new("Volumes", "database", name.clone(), move || {
            store.go(Page::Volumes);
            store.open_volume(name.clone(), None);
        }).keywords(volume.compose_project.clone().unwrap_or_default()));
    }
    for network in &lists.networks {
        let id = network.id.clone();
        list.push(Command::new("Networks", "network", network.name.clone(), move || {
            store.go(Page::Networks);
            store.network_detail.set(Some(id.clone()));
        }).detail(format!("{} {}", network.driver, network.subnet)).keywords(network.compose_project.clone().unwrap_or_default()));
    }
    list
}

pub fn toggle_sidebar(store: Store) {
    let next = !store.collapsed.get_untracked();
    store.collapsed.set(next);
    save_pref("cd.collapsed", if next { "1" } else { "0" });
}

/// Scrolls an element of the page into view once the page shows it.
pub fn scroll_to(id: &'static str) {
    set_timeout(
        move || {
            if let Some(el) = web_sys::window().and_then(|w| w.document()).and_then(|d| d.get_element_by_id(id)) {
                el.scroll_into_view();
                if let Some(el) = el.dyn_ref::<web_sys::HtmlElement>() {
                    let _ = el.focus();
                }
            }
        },
        std::time::Duration::from_millis(150),
    );
}

fn scroll_option_into_view(id: &str) {
    if let Some(el) = web_sys::window().and_then(|w| w.document()).and_then(|d| d.get_element_by_id(id)) {
        let options = web_sys::ScrollIntoViewOptions::new();
        options.set_block(web_sys::ScrollLogicalPosition::Nearest);
        el.scroll_into_view_with_scroll_into_view_options(&options);
    }
}

#[component]
pub fn CommandPalette() -> impl IntoView {
    let store = expect_context::<Store>();
    move || store.palette.get().then(|| view! { <PaletteDialog/> })
}

#[component]
fn PaletteDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    let query = RwSignal::new(String::new());
    let active = RwSignal::new(0usize);
    let lists = RwSignal::new(Lists { images: store.images.get_untracked(), ..Default::default() });
    // The lists of other pages load only while the palette is open.
    if store.connected() {
        leptos::task::spawn_local(async move {
            let (images, volumes, networks) = (api::list_images().await, api::list_volumes().await, api::list_networks().await);
            lists.try_update(|l| {
                if let Ok(images) = images {
                    l.images = images;
                }
                if let Ok(volumes) = volumes {
                    l.volumes = volumes;
                }
                if let Ok(networks) = networks {
                    l.networks = networks;
                }
            });
        });
    }
    let commands = Memo::new(move |_| {
        store.containers.track();
        let mut all = action_commands(store);
        all.extend(page_commands(store));
        all.extend(container_commands(store));
        all.extend(lists.with(|l| resource_commands(store, l)));
        all.extend(app_commands(store));
        StoredCommands(all)
    });
    let results = Memo::new(move |_| commands.with(|c| rank(&c.0, &query.get())));
    Effect::new(move |_| {
        query.track();
        active.set(0);
    });
    let close = move || store.palette.set(false);
    let run = move |index: usize| {
        let Some(command) = results.with_untracked(|r| r.get(index).map(|(i, _)| *i)).and_then(|i| commands.with_untracked(|c| c.0.get(i).cloned())) else { return };
        close();
        (command.run)();
    };
    let input = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(el) = input.get() {
            let _ = el.focus();
        }
    });
    let option_id = |i: usize| format!("palette-option-{i}");
    let on_key = move |ev: leptos::ev::KeyboardEvent| {
        let count = results.with_untracked(Vec::len);
        let step = |by: isize| {
            if count > 0 {
                let next = (active.get_untracked() as isize + by).rem_euclid(count as isize) as usize;
                active.set(next);
                scroll_option_into_view(&option_id(next));
            }
        };
        match ev.key().as_str() {
            "ArrowDown" => step(1),
            "ArrowUp" => step(-1),
            "PageDown" => step(8.min(count.saturating_sub(1)) as isize),
            "PageUp" => step(-(8.min(count.saturating_sub(1)) as isize)),
            "Enter" => run(active.get_untracked()),
            "Escape" => close(),
            // As the footer says; inside a query `?` is typed.
            "?" if query.with_untracked(|q| q.is_empty()) => {
                close();
                store.shortcuts.set(true);
            }
            // The list is read through the input; there is nothing else to move to.
            "Tab" => {}
            _ => return,
        }
        ev.prevent_default();
        ev.stop_propagation();
    };
    let heading = move |index: usize, group: &'static str| results.with(|r| index == 0 || r.get(index - 1).map(|(_, g)| *g) != Some(group));

    view! {
        <div class="modal-wrap palette-wrap" on:click=move |_| close()>
            <div class="palette" role="dialog" aria-modal="true" aria-label="Command palette" on:click=|ev| ev.stop_propagation()>
                <div class="palette-search">
                    <Icon name="search" size=18/>
                    <input
                        class="palette-input"
                        node_ref=input
                        role="combobox"
                        aria-expanded="true"
                        aria-controls="palette-list"
                        aria-autocomplete="list"
                        aria-label="Search pages, actions and resources"
                        aria-activedescendant=move || if results.with(Vec::is_empty) { String::new() } else { option_id(active.get()) }
                        placeholder="Search pages, actions, containers, images…"
                        spellcheck="false"
                        autocomplete="off"
                        prop:value=move || query.get()
                        on:input=move |ev| query.set(event_target_value(&ev))
                        on:keydown=on_key
                    />
                    <kbd>"Esc"</kbd>
                </div>
                <div id="palette-list" class="palette-list" role="listbox" aria-label="Results">
                    {move || results.get().into_iter().enumerate().map(|(index, (command, group))| {
                        let c = commands.with_untracked(|all| all.0[command].clone());
                        view! {
                            {heading(index, group).then(|| view! { <div class="palette-group" role="presentation">{group}</div> })}
                            <div
                                id=option_id(index)
                                role="option"
                                class="palette-item"
                                class:on=move || active.get() == index
                                aria-selected=move || (active.get() == index).to_string()
                                on:mousemove=move |_| if active.get_untracked() != index { active.set(index) }
                                on:click=move |_| run(index)
                            >
                                <Icon name=c.icon size=16/>
                                <span class="palette-title">{c.title.clone()}</span>
                                {(!c.detail.is_empty()).then(|| view! { <span class="palette-detail">{c.detail.clone()}</span> })}
                                {c.shortcut.map(|keys| view! { <span class="palette-keys">{keys.replace("Ctrl", mod_key()).split(' ').map(|k| view! { <kbd>{k.to_string()}</kbd> }).collect_view()}</span> })}
                            </div>
                        }
                    }).collect_view()}
                    {move || results.with(Vec::is_empty).then(|| view! { <div class="palette-empty">"Nothing matches. Try a container, an image or a page name."</div> })}
                </div>
                <div class="palette-foot" aria-hidden="true">
                    <span><kbd>"↑"</kbd><kbd>"↓"</kbd>" move"</span>
                    <span><kbd>"Enter"</kbd>" run"</span>
                    <span><kbd>"Esc"</kbd>" close"</span>
                    <span class="grow"></span>
                    <span><kbd>"?"</kbd>" all shortcuts"</span>
                </div>
                <div class="sr-only" role="status" aria-live="polite">{move || format!("{} results", results.with(Vec::len))}</div>
            </div>
        </div>
    }
}

/// Commands hold closures, which cannot be compared; a new list always counts as changed.
#[derive(Clone)]
struct StoredCommands(Vec<Command>);

impl PartialEq for StoredCommands {
    fn eq(&self, _: &Self) -> bool {
        false
    }
}

// ---------- Shortcuts ----------

/// The shortcuts, as the help lists them: keys and what they do.
pub fn shortcut_list() -> Vec<(&'static str, String, &'static str)> {
    let m = mod_key();
    vec![
        ("General", format!("{m} K"), "Open the command palette"),
        ("General", "?".into(), "Show the keyboard shortcuts"),
        ("General", "/".into(), "Search the list on this page"),
        ("General", format!("{m} B"), "Collapse or expand the sidebar"),
        ("General", "Esc".into(), "Close the dialog, menu or drawer on top"),
        ("Go to", "g o".into(), "Overview"),
        ("Go to", "g c".into(), "Containers"),
        ("Go to", "g p".into(), "Compose"),
        ("Go to", "g i".into(), "Images"),
        ("Go to", "g u".into(), "Image updates"),
        ("Go to", "g v".into(), "Volumes"),
        ("Go to", "g n".into(), "Networks"),
        ("Go to", "g b".into(), "Builds & cache"),
        ("Go to", "g k".into(), "Kubernetes"),
        ("Go to", "g d".into(), "Diagnostics"),
        ("Go to", "g r".into(), "Resources"),
        ("Go to", "g s".into(), "Settings"),
        ("Lists and dialogs", "Tab".into(), "Move to the next control; dialogs keep focus inside"),
        ("Lists and dialogs", "Enter".into(), "Open the focused row"),
        ("Lists and dialogs", "↑ ↓".into(), "Move through the palette's results"),
    ]
}

/// The page a `g` chord goes to.
pub fn chord_page(key: &str) -> Option<(Page, Option<ImagesView>)> {
    Some(match key {
        "o" => (Page::Overview, None),
        "c" => (Page::Containers, None),
        "p" => (Page::Compose, None),
        "i" => (Page::Images, Some(ImagesView::Local)),
        "u" => (Page::Images, Some(ImagesView::Updates)),
        "v" => (Page::Volumes, None),
        "n" => (Page::Networks, None),
        "b" => (Page::Builds, None),
        "k" => (Page::Kubernetes, None),
        "d" => (Page::Diagnostics, None),
        "r" => (Page::Resources, None),
        "s" => (Page::Settings, None),
        _ => return None,
    })
}

#[component]
pub fn ShortcutsDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        store.shortcuts.get().then(|| {
            let list = shortcut_list();
            let mut groups: Vec<&'static str> = list.iter().map(|(g, _, _)| *g).collect();
            groups.dedup();
            view! {
                <div class="modal-wrap" on:click=move |_| store.shortcuts.set(false)>
                    <div class="modal shortcuts" role="dialog" aria-modal="true" aria-labelledby="shortcuts-title" on:click=|ev| ev.stop_propagation()>
                        <h3 id="shortcuts-title">"Keyboard shortcuts"</h3>
                        <p>"Every page, action, container, image, volume and network is a few keys away in the command palette. Single-key shortcuts work while no text field has focus."</p>
                        {groups.into_iter().map(|group| view! {
                            <h4 class="shortcuts-group">{group}</h4>
                            <dl class="shortcuts-list">
                                {list.iter().filter(|(g, _, _)| *g == group).map(|(_, keys, text)| view! {
                                    <dt>{keys.split(' ').map(|k| view! { <kbd>{k.to_string()}</kbd> }).collect_view()}</dt>
                                    <dd>{*text}</dd>
                                }).collect_view()}
                            </dl>
                        }).collect_view()}
                        <div class="modal-actions">
                            <button class="btn primary" on:click=move |_| store.shortcuts.set(false)>"Close"</button>
                        </div>
                    </div>
                </div>
            }
        })
    }
}

/// Whether a key press belongs to a text field (or the terminal) rather than to the app.
fn typing(ev: &web_sys::KeyboardEvent) -> bool {
    let Some(el) = ev.target().and_then(|t| t.dyn_into::<web_sys::HtmlElement>().ok()) else { return false };
    let tag = el.tag_name().to_ascii_lowercase();
    matches!(tag.as_str(), "input" | "textarea" | "select") || el.is_content_editable()
}

fn focus_page_search() -> bool {
    let Some(doc) = web_sys::window().and_then(|w| w.document()) else { return false };
    let found = doc
        .query_selector(".main .input-wrap input:not([disabled]), .main input[type=search]:not([disabled])")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<web_sys::HtmlElement>().ok());
    match found {
        Some(el) => {
            let _ = el.focus();
            true
        }
        None => false,
    }
}

/// Installs the keyboard shortcuts and the focus handling of dialogs. Escape stays with the app's own handler.
pub fn install(store: Store) {
    let pending_g = StoredValue::new(0.0f64);
    window_event_listener(leptos::ev::keydown, move |ev| {
        let key = ev.key();
        let command = ev.ctrl_key() || ev.meta_key();
        if command && !ev.alt_key() && (key.eq_ignore_ascii_case("k") || (ev.shift_key() && key.eq_ignore_ascii_case("p"))) {
            ev.prevent_default();
            store.shortcuts.set(false);
            store.palette.update(|open| *open = !*open);
            return;
        }
        if key == "Tab" {
            trap_focus(&ev);
            return;
        }
        if command && !ev.alt_key() && !ev.shift_key() && key.eq_ignore_ascii_case("b") && !typing(&ev) {
            ev.prevent_default();
            toggle_sidebar(store);
            return;
        }
        // Rows that open a drawer can be opened from the keyboard too.
        if key == "Enter" && !command {
            if let Some(row) = ev.target().and_then(|t| t.dyn_into::<web_sys::HtmlElement>().ok()).filter(|el| el.tag_name().eq_ignore_ascii_case("tr") && el.class_list().contains("clickable")) {
                ev.prevent_default();
                row.click();
            }
            return;
        }
        if command || ev.alt_key() || typing(&ev) || store.palette.get_untracked() || top_modal().is_some() {
            return;
        }
        let now = js_sys::Date::now();
        if now - pending_g.get_value() < 1500.0 {
            pending_g.set_value(0.0);
            if let Some((page, view)) = chord_page(&key) {
                ev.prevent_default();
                match view {
                    Some(view) => store.go_images(view),
                    None => store.go(page),
                }
            }
            return;
        }
        match key.as_str() {
            "g" => pending_g.set_value(now),
            "?" => {
                ev.prevent_default();
                store.shortcuts.set(true);
            }
            "/" => {
                if focus_page_search() {
                    ev.prevent_default();
                }
            }
            _ => {}
        }
    });
    watch_dialogs();
}

// ---------- Dialog focus ----------

const FOCUSABLE: &str = "button:not([disabled]), [href], input:not([disabled]):not([type=hidden]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])";

fn document() -> Option<web_sys::Document> {
    web_sys::window()?.document()
}

/// The dialog on top: the last modal backdrop in the page.
fn top_modal() -> Option<web_sys::Element> {
    let list = document()?.query_selector_all(".modal-wrap").ok()?;
    (list.length() > 0).then(|| list.item(list.length() - 1)).flatten().and_then(|n| n.dyn_into::<web_sys::Element>().ok())
}

fn focusables(root: &web_sys::Element) -> Vec<web_sys::HtmlElement> {
    let Ok(list) = root.query_selector_all(FOCUSABLE) else { return Vec::new() };
    (0..list.length())
        .filter_map(|i| list.item(i))
        .filter_map(|n| n.dyn_into::<web_sys::HtmlElement>().ok())
        .filter(|el| el.offset_parent().is_some() || el.get_client_rects().length() > 0)
        .collect()
}

/// Tab and Shift+Tab go round the controls of the dialog on top instead of leaving it.
fn trap_focus(ev: &web_sys::KeyboardEvent) {
    let Some(modal) = top_modal() else { return };
    let items = focusables(&modal);
    let (Some(first), Some(last)) = (items.first(), items.last()) else { return };
    let active = document().and_then(|d| d.active_element());
    let inside = active.as_ref().is_some_and(|a| modal.contains(Some(a)));
    let on = |el: &web_sys::HtmlElement| active.as_ref().is_some_and(|a| a == el.unchecked_ref::<web_sys::Element>());
    let target = if !inside {
        Some(if ev.shift_key() { last } else { first })
    } else if ev.shift_key() && on(first) {
        Some(last)
    } else if !ev.shift_key() && on(last) {
        Some(first)
    } else {
        None
    };
    if let Some(el) = target {
        ev.prevent_default();
        let _ = el.focus();
    }
}

/// Gives every dialog its role and name for screen readers, moves focus into a dialog that opens and back to where it
/// was when the dialog closes.
fn watch_dialogs() {
    let Some(body) = document().and_then(|d| d.body()) else { return };
    let opened_from: StoredValue<Vec<web_sys::Element>, LocalStorage> = StoredValue::new_local(Vec::new());
    let on_change = Closure::<dyn Fn()>::new(move || {
        let Some(doc) = document() else { return };
        let count = doc.query_selector_all(".modal-wrap").map(|l| l.length() as usize).unwrap_or(0);
        let known = opened_from.with_value(Vec::len);
        if count > known {
            if let Some(modal) = top_modal() {
                label_dialog(&modal);
                let active = doc.active_element();
                opened_from.update_value(|stack| stack.push(active.clone().unwrap_or_else(|| doc.document_element().unwrap())));
                let already_inside = active.is_some_and(|a| modal.contains(Some(&a)));
                if !already_inside {
                    // After the dialog's own effects, which may focus a field of their choice.
                    set_timeout(
                        move || {
                            let inside = document().and_then(|d| d.active_element()).is_some_and(|a| modal.contains(Some(&a)));
                            if !inside {
                                // The first field to fill in, otherwise the first control (usually Cancel or Close).
                                let items = focusables(&modal);
                                let field = items.iter().find(|el| matches!(el.tag_name().to_ascii_lowercase().as_str(), "input" | "textarea" | "select"));
                                if let Some(el) = field.or(items.first()) {
                                    let _ = el.focus();
                                }
                            }
                        },
                        std::time::Duration::from_millis(30),
                    );
                }
            }
        }
        while opened_from.with_value(Vec::len) > count {
            let Some(back) = opened_from.try_update_value(|stack| stack.pop()).flatten() else { break };
            let lost = doc.active_element().is_none_or(|a| a.tag_name().eq_ignore_ascii_case("body"));
            if lost && back.is_connected() {
                if let Some(el) = back.dyn_ref::<web_sys::HtmlElement>() {
                    let _ = el.focus();
                }
            }
        }
    });
    let observer = match web_sys::MutationObserver::new(on_change.as_ref().unchecked_ref()) {
        Ok(o) => o,
        Err(_) => return,
    };
    let options = web_sys::MutationObserverInit::new();
    options.set_child_list(true);
    options.set_subtree(true);
    let _ = observer.observe_with_options(&body, &options);
    on_change.forget();
    std::mem::forget(observer);
}

/// A dialog without a role gets `role="dialog"`, `aria-modal` and its heading as its name.
fn label_dialog(wrap: &web_sys::Element) {
    let Some(dialog) = wrap.first_element_child() else { return };
    if dialog.get_attribute("role").is_none() {
        let _ = dialog.set_attribute("role", "dialog");
        let _ = dialog.set_attribute("aria-modal", "true");
    }
    if dialog.get_attribute("aria-label").is_none() && dialog.get_attribute("aria-labelledby").is_none() {
        if let Some(heading) = dialog.query_selector("h2, h3").ok().flatten() {
            let text = heading.text_content().unwrap_or_default();
            if !text.trim().is_empty() {
                let _ = dialog.set_attribute("aria-label", text.trim());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd(group: &'static str, title: &str, keywords: &str) -> Command {
        Command::new(group, "box", title, || {}).keywords(keywords)
    }

    #[test]
    fn every_word_must_match_and_title_starts_win() {
        assert!(score("stop web", "Stop shop-web-1", "").is_some());
        assert!(score("stop db", "Stop shop-web-1", "").is_none());
        assert!(score("img", "Images", "").unwrap() > score("img", "Go to imaging", "").unwrap_or(0));
        assert!(score("web", "shop-web-1", "").unwrap() > score("web", "cobweb", "").unwrap());
        assert!(score("nginx", "shop-web-1", "nginx:1.27").is_some(), "keywords are searched too");
        assert!(score("shw", "shop-web-1", "").is_some(), "letters in order match as a last resort");
        assert!(score("wbs", "shop-web-1", "").is_none());
        assert!(score("nginx", "Engine proxy and certificates", "").is_none(), "letters in order must start a word");
        assert_eq!(score("   ", "Anything", ""), Some(0));
    }

    #[test]
    fn results_are_grouped_by_their_best_match() {
        let commands = vec![
            cmd("Actions", "Pull an image…", "download"),
            cmd("Go to", "Images", ""),
            cmd("Containers", "shop-web-1", "nginx"),
            cmd("Images", "nginx:1.27", ""),
            cmd("Containers", "Stop shop-web-1", "nginx"),
        ];
        let ranked = rank(&commands, "nginx");
        assert_eq!(ranked.first().map(|r| r.1), Some("Images"), "the title match beats keyword matches");
        let groups: Vec<_> = ranked.iter().map(|r| r.1).collect();
        assert_eq!(groups, ["Images", "Containers", "Containers"], "a group's items stay together");

        let idle = rank(&commands, "");
        assert_eq!(idle.iter().map(|r| r.0).collect::<Vec<_>>(), [0, 1, 2, 4], "without a query: actions, pages and a few containers");
    }

    #[test]
    fn chords_reach_the_main_pages() {
        assert_eq!(chord_page("c"), Some((Page::Containers, None)));
        assert_eq!(chord_page("u"), Some((Page::Images, Some(ImagesView::Updates))));
        assert_eq!(chord_page("x"), None);
    }
}
