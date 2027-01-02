//! Shared building blocks and the app shell (sidebar, status bar, toasts, modal, banner).

use crate::fmt;
use crate::icons;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

#[component]
pub fn Icon(name: &'static str, #[prop(default = 18)] size: u32) -> impl IntoView {
    view! { <span class="icon" inner_html=icons::svg(name, size)></span> }
}

pub fn page_head(title: &'static str, subtitle: impl IntoView + 'static, actions: impl IntoView + 'static) -> impl IntoView {
    view! {
        <div class="page-head">
            <div class="page-title">
                <h1>{title}</h1>
                <p>{subtitle}</p>
            </div>
            <div class="page-actions">{actions}</div>
        </div>
    }
}

pub fn empty_state(icon: &'static str, title: &'static str, text: impl IntoView + 'static) -> impl IntoView {
    view! {
        <div class="empty">
            <span class="icon"><Icon name=icon size=26/></span>
            <h3>{title}</h3>
            <div>{text}</div>
        </div>
    }
}

pub fn skeleton_rows(n: usize) -> impl IntoView {
    view! {
        <div style="padding:18px;display:grid;gap:14px">
            {(0..n).map(|i| view! { <div class="skeleton" style=format!("width:{}%", 92 - (i * 13) % 40)></div> }).collect_view()}
        </div>
    }
}

/// A small percentage bar without threshold colours, for per-container values.
pub fn meter_neutral(pct: f64, label: String) -> impl IntoView {
    view! {
        <div class="meter">
            <div class="bar"><i style=format!("width:{:.1}%", pct.clamp(0.0, 100.0))></i></div>
            <span class="val">{label}</span>
        </div>
    }
}

/// Widths for the columns of a table that fits its box. Each column has a preferred and a minimum
/// width. With room to spare, every column gets its preferred width and the first one takes the rest.
/// In a narrower box every column gives up the same share of what it can spare above its minimum, so
/// the columns still add up to the box. Below the sum of the minimums they stay at their minimums and
/// the box scrolls sideways.
pub fn fit_columns(cols: &[(f64, f64)], avail: f64) -> Vec<f64> {
    let preferred: f64 = cols.iter().map(|c| c.0).sum();
    let minimum: f64 = cols.iter().map(|c| c.1).sum();
    if avail >= preferred {
        let mut widths: Vec<f64> = cols.iter().map(|c| c.0).collect();
        widths[0] += avail - preferred;
        widths
    } else if avail > minimum {
        let squeeze = (preferred - avail) / (preferred - minimum);
        cols.iter().map(|(pref, min)| pref - squeeze * (pref - min)).collect()
    } else {
        cols.iter().map(|c| c.1).collect()
    }
}

/// Column widths of a table whose columns the user can resize by dragging the edges in its header.
///
/// By default the columns fit the table's box ([`fit_columns`]) and follow it when the window, the
/// sidebar or a scrollbar changes its width. The first drag fixes every column at its current width and
/// gives the spare space to the last column, so the dragged edge follows the pointer, and the box
/// scrolls sideways once the columns no longer fit. Double-clicking an edge goes back to the fitted
/// layout. Nothing is stored: the widths reset when the page is left.
#[derive(Clone, Copy)]
pub struct ColumnSizes {
    /// Preferred and minimum width of every column.
    cols: &'static [(f64, f64)],
    /// Inner width of the table's box.
    avail: RwSignal<f64>,
    /// Widths of every column but the last, once the user has resized one.
    set: RwSignal<Option<Vec<f64>>>,
    /// Column being dragged, pointer position and column width when the drag started.
    drag: RwSignal<Option<(usize, f64, f64)>>,
    wrap: NodeRef<leptos::html::Div>,
}

impl ColumnSizes {
    /// Call while the page is built, and give the table's box `node_ref=sizes.wrap()`.
    pub fn new(cols: &'static [(f64, f64)]) -> Self {
        use wasm_bindgen::{closure::Closure, JsCast};
        let sizes = Self { cols, avail: RwSignal::new(0.0), set: RwSignal::new(None), drag: RwSignal::new(None), wrap: NodeRef::new() };
        let observer = StoredValue::new_local(None::<(leptos::web_sys::HtmlDivElement, web_sys::ResizeObserver, Closure<dyn FnMut()>)>);
        Effect::new(move |_| {
            let Some(el) = sizes.wrap.get() else {
                return;
            };
            // A table that is rendered again inside a reactive block gets a new box; follow that one.
            if observer.with_value(|o| o.as_ref().is_some_and(|(seen, _, _)| *seen == el)) {
                return;
            }
            observer.update_value(|o| {
                if let Some((_, ro, _)) = o.take() {
                    ro.disconnect();
                }
            });
            let avail = sizes.avail;
            let target = el.clone();
            let on_resize = Closure::<dyn FnMut()>::new(move || {
                if target.is_connected() {
                    avail.try_set(target.client_width() as f64);
                }
            });
            if let Ok(ro) = web_sys::ResizeObserver::new(on_resize.as_ref().unchecked_ref()) {
                ro.observe(&el);
                observer.set_value(Some((el.clone(), ro, on_resize)));
            }
            avail.set(el.client_width() as f64);
        });
        on_cleanup(move || {
            observer.update_value(|o| {
                if let Some((_, ro, _)) = o.take() {
                    ro.disconnect();
                }
            });
        });
        sizes
    }

    pub fn wrap(self) -> NodeRef<leptos::html::Div> {
        self.wrap
    }

    fn last(self) -> usize {
        self.cols.len() - 1
    }

    pub fn table_class(self) -> impl Fn() -> &'static str + Copy {
        move || if self.drag.with(Option::is_some) { "table cols resizing" } else { "table cols" }
    }

    /// Keeps the columns from being squeezed below their minimums; the box scrolls sideways instead.
    pub fn table_style(self) -> impl Fn() -> String + Copy {
        move || {
            let min = self.set.with(|w| match w {
                Some(w) => w.iter().sum::<f64>() + self.cols[self.last()].1,
                None => self.cols.iter().map(|c| c.1).sum(),
            });
            format!("min-width:{}px", min.ceil())
        }
    }

    pub fn colgroup(self) -> impl IntoView {
        let cols = (0..=self.last())
            .map(|i| {
                // The column without a width (the first by default, the last once the user has resized
                // one) takes what the others leave, so rounding never adds a scrollbar.
                let style = move || match self.set.with(|w| w.as_ref().map(|w| w.get(i).copied())) {
                    Some(Some(width)) => format!("width:{width:.0}px"),
                    Some(None) => String::new(),
                    None if i == 0 => String::new(),
                    None => format!("width:{}px", fit_columns(self.cols, self.avail.get())[i].floor()),
                };
                view! { <col style=style/> }
            })
            .collect_view();
        view! { <colgroup>{cols}</colgroup> }
    }

    /// The drag handle on the right edge of header cell `col`. The last column has none.
    pub fn handle(self, col: usize) -> impl IntoView {
        use wasm_bindgen::JsCast;
        let last = self.last();
        let on_down = move |ev: web_sys::PointerEvent| {
            ev.prevent_default();
            ev.stop_propagation();
            let Some(el) = ev.target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else {
                return;
            };
            let _ = el.set_pointer_capture(ev.pointer_id());
            if self.set.with_untracked(Option::is_none) {
                let rendered: Vec<f64> = el
                    .closest("tr")
                    .ok()
                    .flatten()
                    .map(|tr| {
                        let cells = tr.children();
                        (0..cells.length()).filter_map(|i| cells.item(i)).map(|c| c.get_bounding_client_rect().width()).collect()
                    })
                    .unwrap_or_default();
                let fixed: Vec<f64> = if rendered.len() == last + 1 {
                    rendered[..last].iter().zip(self.cols).map(|(w, c)| w.round().max(c.1)).collect()
                } else {
                    fit_columns(self.cols, self.avail.get_untracked())[..last].iter().map(|w| w.floor()).collect()
                };
                self.set.set(Some(fixed));
            }
            let start = self.set.with_untracked(|w| w.as_ref().map(|w| w[col]).unwrap_or(self.cols[col].1));
            self.drag.set(Some((col, ev.client_x() as f64, start)));
        };
        let on_move = move |ev: web_sys::PointerEvent| {
            let Some((c, x0, w0)) = self.drag.get_untracked() else {
                return;
            };
            let width = (w0 + ev.client_x() as f64 - x0).max(self.cols[c].1).round();
            self.set.update(|w| {
                if let Some(w) = w {
                    w[c] = width;
                }
            });
        };
        let on_up = move |_: web_sys::PointerEvent| {
            if self.drag.get_untracked().is_some() {
                self.drag.set(None);
            }
        };
        let on_reset = move |ev: leptos::ev::MouseEvent| {
            ev.stop_propagation();
            self.drag.set(None);
            self.set.set(None);
        };
        let class = move || if self.drag.with(|d| d.map(|d| d.0) == Some(col)) { "col-resize active" } else { "col-resize" };
        view! {
            <span
                class=class
                title="Drag to resize · double-click to fit the window"
                on:pointerdown=on_down
                on:pointermove=on_move
                on:pointerup=on_up
                on:pointercancel=on_up
                on:click=|ev| ev.stop_propagation()
                on:dblclick=on_reset
            ></span>
        }
    }
}

/// Whether a checkbox is ticked, or partly for one that stands for several rows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tick {
    None,
    Some,
    All,
}

fn tick_of(ticked: usize, total: usize) -> Tick {
    match ticked {
        0 => Tick::None,
        n if n >= total => Tick::All,
        _ => Tick::Some,
    }
}

/// The rows of a table ticked to act on together, keyed by ID or name.
///
/// Only rows the table lists can stay ticked: a row that is deleted, or hidden by the search or a
/// filter, drops out, so an action never reaches rows the user cannot see. Nothing is stored: the
/// selection is gone when the page is left.
#[derive(Clone, Copy)]
pub struct Selection {
    keys: RwSignal<std::collections::HashSet<String>>,
    /// Every row the table lists, top to bottom, for "select all" and Shift ranges.
    order: Memo<Vec<String>>,
    /// The row clicked last, where a Shift-click range starts.
    anchor: RwSignal<Option<String>>,
}

impl Selection {
    pub fn new(order: impl Fn() -> Vec<String> + Send + Sync + 'static) -> Self {
        let order = Memo::new(move |_| order());
        let keys = RwSignal::new(std::collections::HashSet::<String>::new());
        Effect::new(move |_| {
            order.with(|listed| {
                let listed: std::collections::HashSet<&String> = listed.iter().collect();
                if keys.with_untracked(|k| k.iter().any(|key| !listed.contains(key))) {
                    keys.update(|k| k.retain(|key| listed.contains(key)));
                }
            });
        });
        Self { keys, order, anchor: RwSignal::new(None) }
    }

    pub fn has(self, key: &str) -> bool {
        self.keys.with(|k| k.contains(key))
    }

    pub fn count(self) -> usize {
        self.keys.with(|k| k.len())
    }

    pub fn clear(self) {
        self.keys.set(Default::default());
        self.anchor.set(None);
    }

    /// The ticked rows in table order.
    pub fn keys(self) -> Vec<String> {
        self.keys.with_untracked(|k| self.order.with_untracked(|o| o.iter().filter(|key| k.contains(*key)).cloned().collect()))
    }

    fn set(self, keys: &[String], on: bool) {
        self.keys.update(|k| {
            for key in keys {
                if on {
                    k.insert(key.clone());
                } else {
                    k.remove(key);
                }
            }
        });
    }

    /// Ticks or unticks a row. With Shift, every row from the one clicked last gets the same state.
    pub fn click(self, key: &str, shift: bool) {
        let on = !self.keys.with_untracked(|k| k.contains(key));
        let range = shift
            .then(|| self.anchor.get_untracked())
            .flatten()
            .and_then(|from| {
                self.order.with_untracked(|o| {
                    let a = o.iter().position(|k| *k == from)?;
                    let b = o.iter().position(|k| k == key)?;
                    Some(o[a.min(b)..=a.max(b)].to_vec())
                })
            });
        self.set(&range.unwrap_or_else(|| vec![key.to_string()]), on);
        self.anchor.set(Some(key.to_string()));
    }

    /// How many of `keys`, the rows of a group, are ticked.
    pub fn tick_of(self, keys: &[String]) -> Tick {
        self.keys.with(|k| tick_of(keys.iter().filter(|key| k.contains(*key)).count(), keys.len()))
    }

    /// Ticks every row of a group, or unticks them all when they already are.
    pub fn toggle(self, keys: &[String]) {
        let on = self.tick_of(keys) != Tick::All;
        self.set(keys, on);
    }

    pub fn tick_all(self) -> Tick {
        let total = self.order.with(|o| o.len());
        if total == 0 {
            return Tick::None;
        }
        tick_of(self.count(), total)
    }

    pub fn toggle_all(self) {
        let all = self.order.get_untracked();
        self.toggle(&all);
    }
}

/// A checkbox the app draws itself, so it matches the theme and can show "partly".
pub fn tick_box(state: impl Fn() -> Tick + Send + Sync + 'static, label: String, on_click: impl Fn(bool) + Send + Sync + 'static) -> impl IntoView {
    let state = Signal::derive(state);
    let on_click = Callback::new(move |shift: bool| on_click(shift));
    let class = move || match state.get() {
        Tick::All => "tick on",
        Tick::Some => "tick some",
        Tick::None => "tick",
    };
    let checked = move || match state.get() {
        Tick::All => "true",
        Tick::Some => "mixed",
        Tick::None => "false",
    };
    view! {
        <span
            class=class
            role="checkbox"
            aria-checked=checked
            aria-label=label.clone()
            title=label
            tabindex="0"
            // Shift-click ranges, without selecting the text in between.
            on:mousedown=|ev| if ev.shift_key() { ev.prevent_default() }
            on:click=move |ev| {
                ev.stop_propagation();
                on_click.run(ev.shift_key());
            }
            on:keydown=move |ev| {
                if ev.key() == " " || ev.key() == "Enter" {
                    ev.prevent_default();
                    ev.stop_propagation();
                    on_click.run(ev.shift_key());
                }
            }
        ></span>
    }
}

/// The bar that floats over the bottom of the page while rows are ticked.
pub fn bulk_bar(selection: Selection, noun: &'static str, on_delete: impl Fn() + Send + Sync + 'static) -> impl IntoView {
    bulk_bar_with(selection, noun, on_delete, |_| ())
}

pub fn bulk_bar_with<V: IntoView + 'static>(
    selection: Selection,
    noun: &'static str,
    on_delete: impl Fn() + Send + Sync + 'static,
    actions: impl Fn(usize) -> V + Send + Sync + 'static,
) -> impl IntoView {
    let on_delete = Callback::new(move |_: ()| on_delete());
    move || {
        let n = selection.count();
        (n > 0).then(|| {
            view! {
                <div class="bulk-bar" role="toolbar" aria-label="Selected rows">
                    <span class="bulk-count"><strong>{n}</strong>{format!(" {} selected", if n == 1 { noun.to_string() } else { format!("{noun}s") })}</span>
                    <button class="btn ghost sm" on:click=move |_| selection.clear()>"Clear"</button>
                    {actions(n)}
                    <button class="btn danger sm" on:click=move |_| on_delete.run(())><Icon name="trash" size=15/>{format!("Delete {n}")}</button>
                </div>
            }
        })
    }
}

#[component]
pub fn Kpi(
    icon: &'static str,
    label: &'static str,
    #[prop(into)] value: Signal<String>,
    #[prop(into)] unit: Signal<String>,
    #[prop(into)] sub: Signal<String>,
    #[prop(into)] spark: Signal<String>,
) -> impl IntoView {
    view! {
        <div class="card kpi has-spark">
            <div class="kpi-top"><Icon name=icon size=16/>{label}</div>
            <div class="kpi-value">{move || value.get()}<small>{move || unit.get()}</small></div>
            <div class="kpi-sub">{move || sub.get()}</div>
            <div class="kpi-spark" style="color:var(--accent)" inner_html=move || spark.get()></div>
        </div>
    }
}

// ---------------------------------------------------------------- shell

fn nav_item(store: Store, page: Page, icon: &'static str, label: &'static str, badge: Option<Signal<String>>) -> impl IntoView {
    view! {
        <button
            class=move || if store.page.get() == page { "nav-item active" } else { "nav-item" }
            aria-current=move || (store.page.get() == page).then_some("page")
            title=label
            on:click=move |_| store.go(page)
        >
            <Icon name=icon size=19/>
            <span class="label">{label}</span>
            {badge.map(|b| view! { <span class="nav-badge">{move || b.get()}</span> })}
        </button>
    }
}

/// A titled group of sidebar links that folds away when its title is clicked. Every group starts open
/// when the app starts and folding is not remembered; moving to one of its pages opens it again. The
/// icon-only sidebar has no titles, so it always shows every link.
fn nav_section(store: Store, label: &'static str, pages: &'static [Page], items: impl IntoView + 'static) -> impl IntoView {
    let open = RwSignal::new(true);
    Effect::new(move |_| {
        if pages.contains(&store.page.get()) {
            open.set(true);
        }
    });
    let holds_page = move || pages.contains(&store.page.get());
    view! {
        <div class=move || if open.get() { "nav-group" } else { "nav-group closed" }>
            <button
                class="nav-label"
                aria-expanded=move || open.get().to_string()
                title=move || if open.get() { format!("Collapse {label}") } else { format!("Expand {label}") }
                on:click=move |_| open.update(|o| *o = !*o)
            >
                <span class="nav-label-text">{label}</span>
                {move || (!open.get() && holds_page()).then(|| view! { <span class="nav-label-dot" title="The page you are on is in this section"></span> })}
                <Icon name="chevron-down" size=12/>
            </button>
            <div class="nav-group-items">
                <div inert=move || !open.get() && !store.collapsed.get()>{items}</div>
            </div>
        </div>
    }
}

#[component]
pub fn Sidebar() -> impl IntoView {
    let store = expect_context::<Store>();
    let running = Signal::derive(move || {
        let total = store.containers.with(|c| c.len());
        format!("{}/{}", store.running_count(), total)
    });
    let images = Signal::derive(move || store.status.with(|s| s.info.as_ref().map(|i| i.images).unwrap_or(0)).to_string());
    let projects = Signal::derive(move || {
        let names: std::collections::HashSet<String> = store.containers.with(|c| c.iter().filter(|c| !c.is_s2s).filter_map(|c| c.compose_project.clone()).collect());
        if names.is_empty() { String::new() } else { names.len().to_string() }
    });
    // Images whose last scans found critical or high vulnerabilities.
    let risky = Signal::derive(move || {
        let listed = store.images_loaded.get();
        let n = store.image_security.with(|m| {
            m.values()
                .filter(|s| s.combined.critical + s.combined.high > 0)
                .filter(|s| !listed || store.images.with(|l| l.iter().any(|i| i.id == s.image_id)))
                .count()
        });
        if n == 0 { String::new() } else { n.to_string() }
    });
    leptos::task::spawn_local(async move { crate::data::load_security(store, false).await });
    let kube_badge = Signal::derive(move || {
        store.kube.with(|k| match k.state {
            KubeState::Running => "on".to_string(),
            KubeState::Starting => "…".to_string(),
            _ => String::new(),
        })
    });

    let (engine_title, engine_sub) = (
        Signal::derive(move || {
            store.status.with(|s| match (&s.info, s.connected) {
                (Some(i), true) => product(i).to_string(),
                (_, true) => "Connecting…".to_string(),
                _ => "Engine offline".to_string(),
            })
        }),
        Signal::derive(move || {
            store.status.with(|s| match &s.info {
                Some(i) if s.connected => format!("Docker {} · {}", i.server_version, s.context),
                _ => "Not connected".to_string(),
            })
        }),
    );

    view! {
        <aside class="sidebar">
            <div class="brand">
                <span inner_html=icons::LOGO></span>
                <div class="brand-text"><strong>"Container Desktop"</strong><span>"Local container workspace"</span></div>
            </div>
            <button class="nav-search" title=format!("Search pages, actions and resources ({} K)", crate::palette::mod_key()) aria-keyshortcuts="Control+K Meta+K" on:click=move |_| store.palette.set(true)>
                <Icon name="search" size=16/>
                <span class="label">"Search or run…"</span>
                <span class="nav-search-keys"><kbd>{crate::palette::mod_key()}</kbd><kbd>"K"</kbd></span>
            </button>
            <nav class="nav">
                {nav_section(store, "Workspace", &[Page::Overview, Page::Containers, Page::Compose, Page::Images, Page::Security, Page::Volumes, Page::Networks, Page::Identities], view! {
                    {nav_item(store, Page::Overview, "dashboard", "Overview", None)}
                    {nav_item(store, Page::Containers, "box", "Containers", Some(running))}
                    {nav_item(store, Page::Compose, "stack", "Compose", Some(projects))}
                    {nav_item(store, Page::Images, "layers", "Images", Some(images))}
                    {nav_item(store, Page::Security, "shield", "Security", Some(risky))}
                    {nav_item(store, Page::Volumes, "database", "Volumes", None)}
                    {nav_item(store, Page::Networks, "network", "Networks", None)}
                    {nav_item(store, Page::Identities, "key", "Identities", None)}
                })}
                {nav_section(store, "Build", &[Page::Builds, Page::Kubernetes], view! {
                    {nav_item(store, Page::Builds, "hammer", "Builds & cache", None)}
                    {nav_item(store, Page::Kubernetes, "kube", "Kubernetes", Some(kube_badge))}
                })}
                {move || store.sandbox_supported.get().then(|| nav_section(store, "Sandboxes", &[Page::Agents, Page::Sandboxes, Page::Profiles, Page::SandboxCredentials, Page::SandboxLogs], view! {
                    {nav_item(store, Page::Agents, "terminal", "Agents", None)}
                    {nav_item(store, Page::Sandboxes, "box", "Instances", None)}
                    {nav_item(store, Page::Profiles, "sliders", "Profiles", None)}
                    {nav_item(store, Page::SandboxCredentials, "credential", "Credentials", None)}
                    {nav_item(store, Page::SandboxLogs, "list", "Logs", None)}
                }))}
                {nav_section(store, "System", &[Page::Diagnostics, Page::Mcp, Page::Resources, Page::Settings], view! {
                    {nav_item(store, Page::Diagnostics, "activity", "Diagnostics", None)}
                    {nav_item(store, Page::Mcp, "plug", "MCP", Some(Signal::derive(move || match store.mcp_pending.get() {
                        0 => String::new(),
                        n => n.to_string(),
                    })))}
                    {nav_item(store, Page::Resources, "gauge", "Resources", None)}
                    {nav_item(store, Page::Settings, "sliders", "Settings", None)}
                })}
            </nav>
            <div class="sidebar-foot">
                <button class="engine-pill" title="Engine settings" on:click=move |_| store.go(Page::Settings)>
                    <span class=move || if store.connected() { "dot ok" } else { "dot bad" }></span>
                    <span class="engine-text"><strong>{move || engine_title.get()}</strong><span>{move || engine_sub.get()}</span></span>
                </button>
                <div class="foot-actions">
                    <button class="btn ghost icon-only" title="Toggle theme" on:click=move |_| toggle_theme(store)>
                        {move || view! { <Icon name=if store.theme.get() == Theme::Light { "moon" } else { "sun" } size=18/> }}
                    </button>
                    <button class="btn ghost icon-only" title=format!("Collapse sidebar ({} B)", crate::palette::mod_key()) on:click=move |_| crate::palette::toggle_sidebar(store)>
                        <Icon name="sidebar" size=18/>
                    </button>
                </div>
            </div>
        </aside>
    }
}

pub fn toggle_theme(store: Store) {
    let next = match store.theme.get_untracked() {
        Theme::Light => Theme::Dark,
        _ => Theme::Light,
    };
    set_theme(store, next);
}

pub fn set_theme(store: Store, theme: Theme) {
    store.theme.set(theme);
    save_pref("cd.theme", theme.key());
}

pub fn set_accent(store: Store, index: usize) {
    store.accent.set(index);
    save_pref("cd.accent", &index.to_string());
}

#[component]
pub fn StatusBar() -> impl IntoView {
    let store = expect_context::<Store>();
    let totals = Memo::new(move |_| {
        store.stats.with(|m| {
            m.values().fold((0.0, 0u64, 0.0, 0.0), |a, c| (a.0 + c.cpu_percent, a.1 + c.mem_usage, a.2 + c.net_rx_bps, a.3 + c.net_tx_bps))
        })
    });
    let ncpu = move || store.status.with(|s| s.info.as_ref().map(|i| i.ncpu).unwrap_or(1)).max(1) as f64;
    let demo = !crate::api::is_tauri();

    view! {
        <footer class="statusbar">
            <span class="stat">
                <span class=move || if store.connected() { "dot ok" } else { "dot bad" }></span>
                {move || if store.connected() { format!("Connected · {}", store.status.with(|s| s.context.clone())) } else { "Disconnected".to_string() }}
            </span>
            {demo.then(|| view! { <span class="badge warn">"Demo data"</span> })}
            <span class="grow"></span>
            <span class="stat"><Icon name="box" size=14/><b>{move || store.running_count()}</b>" running"</span>
            <span class="stat"><Icon name="cpu" size=14/><b>{move || fmt::percent(totals.get().0 / ncpu())}</b></span>
            <span class="stat"><Icon name="memory" size=14/><b>{move || fmt::bytes_iec(totals.get().1 as f64)}</b></span>
            <span class="stat"><Icon name="arrow-down" size=14/><b>{move || fmt::rate(totals.get().2)}</b></span>
            <span class="stat"><Icon name="arrow-up" size=14/><b>{move || fmt::rate(totals.get().3)}</b></span>
        </footer>
    }
}

#[component]
pub fn Toasts() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="toasts" role="status" aria-live="polite">
            <For each=move || store.toasts.get() key=|t| t.id let:toast>
                <div class=match toast.kind { ToastKind::Ok => "toast ok", ToastKind::Bad => "toast bad", ToastKind::Info => "toast info" }>
                    <Icon name=match toast.kind { ToastKind::Ok => "check", ToastKind::Bad => "alert", ToastKind::Info => "info" } size=18/>
                    <span>{toast.text.clone()}</span>
                </div>
            </For>
        </div>
    }
}

#[component]
pub fn ConfirmModal() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        store.confirm.get().map(|c| {
            let picked = RwSignal::new(0usize);
            let choices = StoredValue::new(c.choices.clone());
            let fallback = StoredValue::new((c.label.clone(), c.danger, c.on_confirm.clone()));
            // The label, danger and action of the button: those of the picked choice, if the dialog offers any.
            let current = move || {
                choices
                    .with_value(|list| list.get(picked.get()).map(|ch| (ch.label.clone(), ch.danger, ch.on_confirm.clone())))
                    .unwrap_or_else(|| fallback.get_value())
            };
            view! {
                <div class="modal-wrap" on:click=move |_| store.confirm.set(None)>
                    <div class="modal" on:click=|ev| ev.stop_propagation()>
                        <h3>{c.title.clone()}</h3>
                        <p>{c.message.clone()}</p>
                        {(!c.items.is_empty()).then(|| view! {
                            <ul class="confirm-items">
                                {c.items.iter().map(|name| view! { <li title=name.clone()>{name.clone()}</li> }).collect_view()}
                            </ul>
                        })}
                        {(!c.choices.is_empty()).then(|| view! {
                            <div class="choice-list" role="radiogroup" aria-label="Options">
                                {c.choices.iter().enumerate().map(|(i, ch)| view! {
                                    <label class="choice" class:on=move || picked.get() == i class:danger=ch.danger>
                                        <input type="radio" name="confirm-choice" prop:checked=move || picked.get() == i on:change=move |_| picked.set(i)/>
                                        <span class="names">
                                            <strong>{ch.title.clone()}</strong>
                                            <span class="faint">{ch.detail.clone()}</span>
                                        </span>
                                    </label>
                                }).collect_view()}
                            </div>
                        })}
                        <div class="modal-actions">
                            <button class="btn" on:click=move |_| store.confirm.set(None)>"Cancel"</button>
                            <button class=move || if current().1 { "btn danger" } else { "btn primary" } on:click=move |_| {
                                let (_, _, run) = current();
                                store.confirm.set(None);
                                run(());
                            }>{move || current().0}</button>
                        </div>
                    </div>
                </div>
            }
        })
    }
}

#[component]
pub fn PromptModal() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        store.prompt.get().map(|p| {
            let value = RwSignal::new(p.value.clone());
            let on_submit = StoredValue::new(p.on_submit.clone());
            let submit = move || {
                let text = value.get_untracked();
                if text.trim().is_empty() {
                    return;
                }
                let run = on_submit.get_value();
                store.prompt.set(None);
                run(text.trim().to_string());
            };
            let input = NodeRef::<leptos::html::Input>::new();
            Effect::new(move |_| {
                if let Some(el) = input.get() {
                    let _ = el.focus();
                    el.select();
                }
            });
            view! {
                <div class="modal-wrap" on:click=move |_| store.prompt.set(None)>
                    <div class="modal" on:click=|ev| ev.stop_propagation()>
                        <h3>{p.title.clone()}</h3>
                        <label class="field-label">{p.label.clone()}</label>
                        <input
                            class="input"
                            style="width:100%"
                            node_ref=input
                            prop:value=move || value.get()
                            on:input=move |ev| value.set(event_target_value(&ev))
                            on:keydown=move |ev| {
                                if ev.key() == "Enter" {
                                    submit();
                                }
                            }
                        />
                        <div class="modal-actions">
                            <button class="btn" on:click=move |_| store.prompt.set(None)>"Cancel"</button>
                            <button class="btn primary" on:click=move |_| submit()>{p.confirm.clone()}</button>
                        </div>
                    </div>
                </div>
            }
        })
    }
}

#[component]
pub fn EngineBanner() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        let status = store.status.get();
        (!status.connected).then(|| {
            let rd = store.rd.get();
            let detail = status.error.clone().unwrap_or_else(|| "Looking for a running container engine…".to_string());
            let starting = matches!(rd.phase, RdPhase::Starting | RdPhase::Stopping) || rd.busy.is_some();
            let can_start = rd.installed && rd.phase == RdPhase::Stopped;
            let bundled = rd.kind == BackendKind::Bundled;
            let hint = if bundled {
                if rd.needs_wsl {
                    " WSL 2, which the built-in backend runs in, is not installed. Open Engine & resources to install it."
                } else {
                    match rd.phase {
                        RdPhase::Starting => " The built-in backend is starting up; this view connects automatically.",
                        RdPhase::Stopping => " The built-in backend is shutting down.",
                        RdPhase::Stopped => " The built-in backend is not running.",
                        _ => " Start the built-in backend and this view connects automatically.",
                    }
                }
            } else if rd.installed {
                match rd.phase {
                    RdPhase::Starting => " Rancher Desktop is starting up; this view connects automatically.",
                    RdPhase::Stopping => " Rancher Desktop is shutting down.",
                    RdPhase::Stopped => " Rancher Desktop is installed but not running.",
                    _ => " Start Rancher Desktop (or another Docker-compatible engine) and this view connects automatically.",
                }
            } else {
                " Start Rancher Desktop (or another Docker-compatible engine) and this view connects automatically."
            };
            let start_label = if bundled { "Start backend" } else { "Start Rancher Desktop" };
            view! {
                <div class="banner">
                    <Icon name="alert" size=22/>
                    <div class="banner-body">
                        <strong>"No container engine is reachable"</strong>
                        <span>{detail}{hint}</span>
                    </div>
                    {can_start.then(|| view! {
                        <button class="btn primary" on:click=move |_| start_engine(store)><Icon name="power" size=15/>{start_label}</button>
                    })}
                    {starting.then(|| view! { <span class="badge info">"Working…"</span> })}
                    <button class="btn" on:click=move |_| store.go(Page::Resources)>"Engine & resources"</button>
                </div>
            }
        })
    }
}

/// Starts Rancher Desktop, or the built-in backend in the full edition.
pub fn start_engine(store: Store) {
    let name = if store.rd.with_untracked(|r| r.kind == BackendKind::Bundled) { "the built-in backend" } else { "Rancher Desktop" };
    store.toast(ToastKind::Info, format!("Starting {name}…"));
    leptos::task::spawn_local(async move {
        if let Err(e) = crate::api::rd_start().await {
            store.toast(ToastKind::Bad, e);
        }
        if let Ok(rd) = crate::api::rd_status().await {
            store.rd.set(rd);
        }
    });
}

// ---------------------------------------------------------------- helpers shared by pages

/// Container name → short label for legends and lists.
pub fn container_label(c: &ContainerSummary) -> String {
    match (&c.compose_project, &c.compose_service) {
        (Some(_), Some(service)) => service.clone(),
        _ => c.name.clone(),
    }
}

pub fn state_badge(state: &str, status: &str) -> impl IntoView {
    let class = match state {
        "running" => "badge ok",
        "paused" => "badge warn",
        "restarting" => "badge info",
        "dead" => "badge bad",
        _ => "badge",
    };
    let text = if state == "exited" {
        status
            .strip_prefix("Exited (")
            .and_then(|rest| rest.split(')').next())
            .filter(|code| *code != "0")
            .map(|code| format!("Exited ({code})"))
            .unwrap_or_else(|| "Exited".to_string())
    } else {
        let mut s = state.to_string();
        if let Some(first) = s.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        s
    };
    view! { <span class=class><span class=format!("dot {state}") style="width:7px;height:7px;animation:none"></span>{text}</span> }
}

pub fn platform_chip(platform: &str) -> impl IntoView {
    let (os, arch) = platform.split_once('/').unwrap_or(("", platform));
    let base = arch.split('/').next().unwrap_or(arch);
    let tone = match base {
        "amd64" | "x86_64" => "tone-blue",
        "arm64" | "aarch64" => "tone-violet",
        "arm" => "tone-amber",
        "riscv64" => "tone-pink",
        "ppc64le" | "s390x" => "tone-green",
        "386" => "tone-orange",
        _ => "tone-slate",
    };
    let os = os.to_string();
    let arch = arch.to_string();
    view! {
        <span class=format!("chip {tone}")>
            {(!os.is_empty()).then(|| view! { <span class="chip-k">{os.clone()}</span> })}
            <span>{arch}</span>
        </span>
    }
}

pub fn port_chips(ports: &[PortMapping], max: usize) -> impl IntoView {
    let published: Vec<PortMapping> = {
        let mut seen = std::collections::HashSet::new();
        ports
            .iter()
            .filter(|p| p.public_port.is_some())
            .filter(|p| seen.insert((p.public_port, p.private_port, p.proto.clone())))
            .cloned()
            .collect()
    };
    let extra = published.len().saturating_sub(max);
    let chips = published
        .into_iter()
        .take(max)
        .map(|p| {
            let public = p.public_port.unwrap_or(0);
            let url = format!("http://localhost:{public}");
            let title = format!("Open {url}");
            view! {
                <button class="chip link" title=title on:click=move |ev| {
                    ev.stop_propagation();
                    let url = url.clone();
                    leptos::task::spawn_local(async move {
                        let _ = crate::api::open_url(&url).await;
                    });
                }>{format!("{public}→{}", p.private_port)}</button>
            }
        })
        .collect_view();
    view! {
        <span style="display:inline-flex;gap:6px;flex-wrap:wrap">
            {chips}
            {(extra > 0).then(|| view! { <span class="chip tone-slate">{format!("+{extra}")}</span> })}
        </span>
    }
}

#[cfg(test)]
mod tests {
    use super::fit_columns;

    const COLS: &[(f64, f64)] = &[(300.0, 160.0), (150.0, 100.0), (120.0, 120.0)];

    #[test]
    fn spare_room_goes_to_the_first_column() {
        assert_eq!(fit_columns(COLS, 1000.0), vec![730.0, 150.0, 120.0]);
    }

    #[test]
    fn a_narrower_box_shrinks_every_column_towards_its_minimum_and_still_fits() {
        let widths = fit_columns(COLS, 480.0);
        assert!((widths.iter().sum::<f64>() - 480.0).abs() < 1e-9);
        // 90 of the 190 that can be spared: each column gives up the same share.
        assert!((widths[0] - (300.0 - 140.0 * 90.0 / 190.0)).abs() < 1e-9);
        assert!((widths[1] - (150.0 - 50.0 * 90.0 / 190.0)).abs() < 1e-9);
        assert_eq!(widths[2], 120.0);
    }

    #[test]
    fn below_the_minimums_every_column_keeps_its_minimum() {
        assert_eq!(fit_columns(COLS, 200.0), vec![160.0, 100.0, 120.0]);
    }
}
