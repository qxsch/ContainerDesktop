use crate::components::*;
use crate::data;
use crate::pages::{builds::Builds, containers::Containers, drawer::ContainerDrawer, images::Images, networks::Networks, overview::Overview, settings::Settings, volumes::Volumes};
use crate::store::*;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

fn apply_theme(theme: Theme, accent: usize) {
    let Some(window) = web_sys::window() else { return };
    let Some(root) = window.document().and_then(|d| d.document_element()) else { return };
    let resolved = match theme {
        Theme::Dark => "dark",
        Theme::Light => "light",
        Theme::System => {
            let light = window.match_media("(prefers-color-scheme: light)").ok().flatten().map(|m| m.matches()).unwrap_or(false);
            if light { "light" } else { "dark" }
        }
    };
    let _ = root.set_attribute("data-theme", resolved);
    if let Some(el) = root.dyn_ref::<web_sys::HtmlElement>() {
        let style = el.style();
        let a = &ACCENTS[accent.min(ACCENTS.len() - 1)];
        let _ = style.set_property("--accent", a.a);
        let _ = style.set_property("--accent-2", a.b);
        let _ = style.set_property("--accent-rgb", a.a_rgb);
        let _ = style.set_property("--accent-2-rgb", a.b_rgb);
    }
}

#[component]
pub fn App() -> impl IntoView {
    let store = Store::new();
    provide_context(store);
    data::init(store);

    Effect::new(move |_| apply_theme(store.theme.get(), store.accent.get()));

    Effect::new(move |_| {
        let page = store.page.get();
        store.refresh_tick.track();
        let force = store.force.get_untracked();
        if force {
            store.force.set(false);
        }
        data::request(store, page, force);
    });

    window_event_listener(leptos::ev::keydown, move |ev| {
        if ev.key() == "Escape" {
            if store.confirm.get_untracked().is_some() {
                store.confirm.set(None);
            } else if store.drawer.get_untracked().is_some() {
                store.drawer.set(None);
            }
        }
    });

    view! {
        <div class=move || if store.collapsed.get() { "app collapsed" } else { "app" }>
            <Sidebar/>
            <main class="main">
                <EngineBanner/>
                {move || match store.page.get() {
                    Page::Overview => view! { <Overview/> }.into_any(),
                    Page::Containers => view! { <Containers/> }.into_any(),
                    Page::Images => view! { <Images/> }.into_any(),
                    Page::Volumes => view! { <Volumes/> }.into_any(),
                    Page::Networks => view! { <Networks/> }.into_any(),
                    Page::Builds => view! { <Builds/> }.into_any(),
                    Page::Settings => view! { <Settings/> }.into_any(),
                }}
            </main>
            <StatusBar/>
            <ContainerDrawer/>
            <ConfirmModal/>
            <Toasts/>
        </div>
    }
}
