use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use leptos::prelude::*;

fn select_engine(store: Store, name: String) {
    store.run(async move {
        api::select_context(&name).await?;
        store.context_pref.set(name.clone());
        save_pref("cd.context", &name);
        Ok(format!("Selected {}", if name == "auto" { "automatic engine detection" } else { name.as_str() }))
    });
}

fn save_prefs(store: Store, change: impl FnOnce(&mut cd_models::AppPrefs)) {
    let mut prefs = store.prefs.get_untracked();
    change(&mut prefs);
    store.prefs.set(prefs.clone());
    leptos::task::spawn_local(async move {
        if let Err(e) = api::set_prefs(&prefs).await {
            store.toast(ToastKind::Bad, e);
        }
    });
}

#[component]
fn LaunchAtLogin() -> impl IntoView {
    let store = expect_context::<Store>();
    let active = RwSignal::new(None::<bool>);
    let busy = RwSignal::new(false);
    let refresh = move |change: Option<bool>| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        leptos::task::spawn_local(async move {
            let result = match change {
                Some(enabled) => api::set_launch_at_login(enabled).await,
                None => api::get_launch_at_login().await,
            };
            match result {
                Ok(enabled) => { active.try_set(Some(enabled)); }
                Err(e) => {
                    store.toast(ToastKind::Bad, e);
                    let state = if change.is_some() { api::get_launch_at_login().await.ok() } else { None };
                    active.try_set(state);
                }
            }
            busy.try_set(false);
        });
    };
    refresh(None);
    let focus = window_event_listener(leptos::ev::focus, move |_| refresh(None));
    on_cleanup(move || focus.remove());

    view! {
        <div class="row-between">
            <span class="names"><strong>"Launch at login"</strong><span class="faint">
                {move || match active.get() {
                    Some(_) => "Open Container Desktop automatically when you sign in.",
                    None if busy.get() => "Checking login settings...",
                    None => "Could not read login settings. Return to Settings to retry.",
                }}
            </span></span>
            <button
                class=move || if active.get() == Some(true) { "switch on" } else { "switch" }
                role="switch" aria-label="Launch at login" aria-checked=move || if active.get() == Some(true) { "true" } else { "false" }
                disabled=move || busy.get() || active.get().is_none()
                on:click=move |_| refresh(active.get_untracked().map(|value| !value))
            ></button>
        </div>
    }
}

#[component]
pub fn Settings() -> impl IntoView {
    let store = expect_context::<Store>();

    view! {
        <div class="page settings">
            {page_head("Settings", "Engine connection and appearance", ())}

            <div class="grid cols-2">
                <div class="card">
                    <div class="card-head"><h3>"Container engine"</h3>
                        <span class=move || if store.connected() { "badge ok" } else { "badge bad" }>{move || if store.connected() { "Connected" } else { "Offline" }}</span>
                    </div>
                    {move || store.status.with(|s| match &s.info {
                        Some(i) if s.connected => view! {
                            <dl class="kv">
                                <dt>"Product"</dt><dd>{product(i)}</dd>
                                <dt>"Engine"</dt><dd>{format!("Docker {} (API {})", i.server_version, i.api_version)}</dd>
                                <dt>"Platform"</dt><dd>{format!("{}/{}", i.os, i.arch)}</dd>
                                <dt>"Kernel"</dt><dd>{i.kernel.clone()}</dd>
                                <dt>"Resources"</dt><dd>{format!("{} CPUs · {}", i.ncpu, fmt::bytes_iec(i.mem_total as f64))}</dd>
                                <dt>"Image store"</dt><dd>{format!("{} ({})", if i.containerd_store { "containerd" } else { "classic" }, i.storage_driver)}</dd>
                                <dt>"Context"</dt><dd>{s.context.clone()}</dd>
                                <dt>"Endpoint"</dt><dd class="mono" style="font-size:12px">{s.endpoint.clone()}</dd>
                            </dl>
                        }.into_any(),
                        _ => view! {
                            <p class="muted">{s.error.clone().unwrap_or_else(|| "No engine is reachable right now.".to_string())}</p>
                        }.into_any(),
                    })}
                </div>

                <div class="card">
                    <div class="card-head"><h3>"Engine selection"</h3><span class="hint">"docker contexts"</span></div>
                    <div style="display:grid;gap:8px">
                        {move || {
                            let pref = store.context_pref.get();
                            let auto = pref == "auto";
                            let auto_row = view! {
                                <button class="card row-between" style=format!("padding:10px 14px;text-align:left;{}", if auto { "border-color:var(--accent)" } else { "" }) on:click=move |_| select_engine(store, "auto".to_string())>
                                    <span class="cell-main"><Icon name="plug" size=18/><span class="names"><strong>"Automatic"</strong><span class="faint">"Follows the docker CLI context and falls back to any running engine"</span></span></span>
                                    {auto.then(|| view! { <span class="badge accent">"selected"</span> })}
                                </button>
                            };
                            let rows = store.contexts.get().into_iter().map(|c| {
                                let selected = pref == c.name;
                                let name = c.name.clone();
                                view! {
                                    <button class="card row-between" style=format!("padding:10px 14px;text-align:left;{}", if selected { "border-color:var(--accent)" } else { "" }) on:click=move |_| select_engine(store, name.clone())>
                                        <span class="cell-main"><Icon name="box" size=18/><span class="names"><strong>{c.name.clone()}</strong><span class="mono">{c.endpoint.clone()}</span></span></span>
                                        <span style="display:inline-flex;gap:6px">
                                            {c.current.then(|| view! { <span class="badge">"CLI default"</span> })}
                                            {selected.then(|| view! { <span class="badge accent">"selected"</span> })}
                                        </span>
                                    </button>
                                }
                            }).collect_view();
                            view! { {auto_row}{rows} }
                        }}
                    </div>
                </div>
            </div>

            <crate::pages::registries::RegistrySettings/>
            <crate::pages::engine_network::EngineNetworkSettings/>

            <div class="card" style="margin-top:16px">
                <div class="card-head">
                    <h3>"Keyboard"</h3>
                    <button class="btn sm" on:click=move |_| store.shortcuts.set(true)>"Keyboard shortcuts"</button>
                </div>
                <div class="row-between">
                    <span class="names"><strong id="single-keys">"Single-key shortcuts"</strong>
                        <span class="faint">"Use ? for help, / for search and g followed by a page key. The command palette works either way."</span>
                    </span>
                    <button role="switch" aria-labelledby="single-keys" aria-checked=move || store.single_keys.get().to_string()
                        class="switch" class:on=move || store.single_keys.get() on:click=move |_| {
                            let on = !store.single_keys.get_untracked();
                            store.single_keys.set(on);
                            save_pref("cd.singleKeys", if on { "on" } else { "off" });
                        }></button>
                </div>
            </div>

            <div class="grid cols-2" style="margin-top:16px">
                <div class="card">
                    <div class="card-head"><h3>"Appearance"</h3></div>
                    <div style="display:grid;gap:20px">
                        <div class="row-between">
                            <span>"Theme"</span>
                            <div class="seg">
                                {[(Theme::Dark, "Dark", "moon"), (Theme::Light, "Light", "sun"), (Theme::System, "System", "sliders")].into_iter().map(|(t, label, icon)| view! {
                                    <button class=move || if store.theme.get() == t { "on" } else { "" } on:click=move |_| set_theme(store, t)><Icon name=icon size=14/>{label}</button>
                                }).collect_view()}
                            </div>
                        </div>
                        <div>
                            <div style="margin-bottom:10px">"Accent"</div>
                            <div class="swatches">
                                {ACCENTS.iter().enumerate().map(|(i, a)| view! {
                                    <button
                                        class=move || if store.accent.get() == i { "swatch on" } else { "swatch" }
                                        title=a.name
                                        style=format!("background:linear-gradient(135deg,{},{})", a.a, a.b)
                                        on:click=move |_| set_accent(store, i)
                                    ></button>
                                }).collect_view()}
                            </div>
                        </div>
                    </div>
                </div>

                <div class="card">
                    <div class="card-head"><h3>"Compatibility"</h3></div>
                    <div style="display:grid;gap:12px">
                        <div class="row-between"><span class="cell-main"><Icon name="plug" size=16/>"Docker Engine API"</span>
                            {move || if store.connected() { view! { <span class="badge ok">"connected"</span> }.into_any() } else { view! { <span class="badge bad">"offline"</span> }.into_any() }}
                        </div>
                        <div class="row-between"><span class="cell-main"><Icon name="hammer" size=16/>"docker buildx"</span>
                            {move || match store.builders.get() {
                                Some(r) if r.available => view! { <span class="badge ok">{format!("{} builder(s)", r.builders.len())}</span> }.into_any(),
                                Some(_) => view! { <span class="badge warn">"docker CLI not found"</span> }.into_any(),
                                None => view! { <span class="badge">"checking…"</span> }.into_any(),
                            }}
                        </div>
                        <div class="row-between"><span class="cell-main"><Icon name="code" size=16/>"VS Code dev containers"</span><span class="badge info">"use the docker CLI and context"</span></div>
                        <p class="muted" style="font-size:12.5px">"Container Desktop talks to the engine through the standard Docker API, so containers started from the docker CLI, Compose or dev containers show up here."</p>
                    </div>
                </div>
            </div>

            <div class="card" style="margin-top:16px">
                <div class="card-head"><h3>"Desktop app"</h3><span class="hint">{format!("{} icon and window behaviour", crate::platform::tray())}</span></div>
                <div class="stack">
                    <LaunchAtLogin/>
                    <div class="row-between">
                        <span class="names"><strong>{format!("Keep running in the {} when the window is closed", crate::platform::tray())}</strong><span class="faint">{format!("The {} icon shows the engine state and has Open and Quit. Turn this off to quit when the window closes.", crate::platform::tray())}</span></span>
                        <button
                            class=move || if store.prefs.with(|p| p.close_to_tray) { "switch on" } else { "switch" }
                            title=format!("Close to the {}", crate::platform::tray())
                            on:click=move |_| save_prefs(store, |p| p.close_to_tray = !p.close_to_tray)
                        ></button>
                    </div>
                    <div class="row-between">
                        <span class="names"><strong>{format!("Pause live statistics while in the {}", crate::platform::tray())}</strong><span class="faint">{format!("CPU, memory, network and disk metrics and the periodic refresh stop while the window is hidden in the {}, and resume when you open it.", crate::platform::tray())}</span></span>
                        <button
                            class=move || if store.prefs.with(|p| p.close_to_tray && p.pause_stats_in_tray) { "switch on" } else { "switch" }
                            title=format!("Pause live statistics in the {}", crate::platform::tray())
                            disabled=move || !store.prefs.with(|p| p.close_to_tray)
                            on:click=move |_| save_prefs(store, |p| p.pause_stats_in_tray = !p.pause_stats_in_tray)
                        ></button>
                    </div>
                </div>
            </div>

            <div class="card" style="margin-top:16px">
                <div class="row-between about-row">
                    <div class="cell-main"><span inner_html=crate::icons::LOGO></span><span class="names"><strong>"Container Desktop"</strong><span class="faint">{format!("v{} · Apache-2.0", env!("CARGO_PKG_VERSION"))}</span></span></div>
                    <crate::pages::update::UpdateSettings/>
                </div>
            </div>
        </div>
    }
}
