use crate::components::*;
use crate::data;
use crate::pages::{
    build_run::BuildDialog, builds::Builds, compose::{Compose, DeployDialog}, containers::Containers, create_dialogs::CreateDialogs, drawer::ContainerDrawer, images::Images, kubernetes::Kubernetes,
    net_dialogs::NetworkDialogs, networks::Networks, overview::Overview, resources::{DataDiskBanner, GrowDiskDialog, Resources}, settings::Settings, update::{UpdateBanner, UpdateDialog}, volume_drawer::{VolumeDialogs, VolumeDrawer}, volumes::Volumes,
};
use crate::store::*;
use cd_models::WindowTheme;
use leptos::prelude::*;
use wasm_bindgen::prelude::Closure;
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

    // The native title bar takes its colours from the same tokens as the UI.
    let css = window.get_computed_style(&root).ok().flatten();
    let token = |name: &str| css.as_ref().and_then(|c| c.get_property_value(name).ok()).map(|v| v.trim().to_string()).unwrap_or_default();
    let native = WindowTheme {
        mode: theme.key().to_string(),
        dark: resolved == "dark",
        caption: token("--titlebar"),
        text: token("--text"),
        border: token("--titlebar-border"),
        background: token("--bg"),
    };
    leptos::task::spawn_local(async move {
        let _ = crate::api::window_theme(&native).await;
    });
}

#[component]
pub fn App() -> impl IntoView {
    let store = Store::new();
    provide_context(store);
    data::init(store);
    let image_ops = crate::pages::image_ops::init(store);

    // Page-local selections, forms and previews belong to one engine, not just a resource name.
    let engine = Memo::new(move |_| store.status.with(|s| (s.context.clone(), s.endpoint.clone())));
    let active_page = move || {
        engine.track();
        store.page.get()
    };

    Effect::new(move |_| apply_theme(store.theme.get(), store.accent.get()));

    // In System mode, follow the system when it switches between light and dark.
    if let Some(query) = web_sys::window().and_then(|w| w.match_media("(prefers-color-scheme: light)").ok().flatten()) {
        let on_change = Closure::<dyn Fn()>::new(move || {
            if store.theme.get_untracked() == Theme::System {
                apply_theme(Theme::System, store.accent.get_untracked());
            }
        });
        query.set_onchange(Some(on_change.as_ref().unchecked_ref()));
        on_change.forget();
    }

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
        if ev.key() != "Escape" {
            return;
        }
        // Textareas (the file editor, the terminal) own Escape.
        let in_textarea = ev
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
            .map(|el| el.tag_name().eq_ignore_ascii_case("textarea"))
            .unwrap_or(false);
        if in_textarea {
            return;
        }
        if store.palette.get_untracked() {
            store.palette.set(false);
        } else if store.shortcuts.get_untracked() {
            store.shortcuts.set(false);
        } else if store.prompt.get_untracked().is_some() {
            store.prompt.set(None);
        } else if store.confirm.get_untracked().is_some() {
            store.confirm.set(None);
        } else if image_ops.close_top() {
            // A row menu, or the Pull or Retag dialog, was open and is closed now.
        } else if store.update_open.get_untracked() {
            if !store.update.with_untracked(|s| s.installing()) {
                store.update_open.set(false);
            }
        } else if store.build_dialog.get_untracked().is_some() {
            store.build_dialog.set(None);
        } else if store.compose_deploy.get_untracked() {
            store.compose_deploy.set(false);
        } else if store.disk_grow.get_untracked() {
            store.disk_grow.set(false);
        } else if store.volume_dialog.get_untracked().is_some() {
            store.volume_dialog.set(None);
        } else if store.volume_create.get_untracked().is_some() {
            store.volume_create.set(None);
        } else if store.container_create.get_untracked().is_some() {
            store.close_container_dialog();
        } else if store.azure_network.get_untracked().is_some() {
            store.azure_network.set(None);
        } else if store.identity_add.get_untracked() {
            store.identity_add.set(false);
        } else if store.network_create.get_untracked() {
            store.network_create.set(false);
        } else if store.network_detail.get_untracked().is_some() {
            store.network_detail.set(None);
        } else if store.network_topology.get_untracked().is_some() {
            store.network_topology.set(None);
        } else if store.files.get_untracked().is_some() {
            store.files.set(None);
        } else if store.drawer.get_untracked().is_some() {
            store.drawer.set(None);
        } else if store.image_drawer.get_untracked().is_some() {
            store.image_drawer.set(None);
        }
    });
    crate::palette::install(store);

    view! {
        <div class=move || if store.collapsed.get() { "app collapsed" } else { "app" }>
            <button class="skip-link" on:click=|_| {
                if let Some(main) = web_sys::window().and_then(|w| w.document()).and_then(|d| d.get_element_by_id("main")).and_then(|m| m.dyn_into::<web_sys::HtmlElement>().ok()) {
                    let _ = main.focus();
                }
            }>"Skip to content"</button>
            <Sidebar/>
            <main class="main" id="main" tabindex="-1">
                <EngineBanner/>
                <UpdateBanner/>
                <DataDiskBanner/>
                {move || match active_page() {
                    Page::Overview => view! { <Overview/> }.into_any(),
                    Page::Containers => view! { <Containers/> }.into_any(),
                    Page::Compose => view! { <Compose/> }.into_any(),
                    Page::Images => view! { <crate::pages::registries::ImagesWorkspace><Images/></crate::pages::registries::ImagesWorkspace> }.into_any(),
                    Page::Security => view! { <crate::pages::security::Security/> }.into_any(),
                    Page::Volumes => view! { <Volumes/> }.into_any(),
                    Page::Networks => view! { <Networks/> }.into_any(),
                    Page::Identities => view! { <crate::pages::identities::Identities/> }.into_any(),
                    Page::Builds => view! { <Builds/> }.into_any(),
                    Page::Kubernetes => view! { <Kubernetes/> }.into_any(),
                    Page::Diagnostics => view! { <crate::pages::diagnostics::Diagnostics/> }.into_any(),
                    Page::Mcp => view! { <crate::pages::mcp::Mcp/> }.into_any(),
                    Page::Agents => view! { <crate::pages::sandboxes::Agents/> }.into_any(),
                    Page::Sandboxes => view! { <crate::pages::sandboxes::Sandboxes profiles=false/> }.into_any(),
                    Page::Profiles => view! { <crate::pages::sandboxes::Sandboxes profiles=true/> }.into_any(),
                    Page::SandboxCredentials => view! { <crate::pages::sandbox_credentials::SandboxCredentials/> }.into_any(),
                    Page::SandboxLogs => view! { <crate::pages::sandbox_logs::SandboxLogs/> }.into_any(),
                    Page::Resources => view! { <Resources/> }.into_any(),
                    Page::Settings => view! { <Settings/> }.into_any(),
                }}
            </main>
            <StatusBar/>
            <ContainerDrawer/>
            <crate::pages::image_drawer::ImageDrawer/>
            <VolumeDrawer/>
            <VolumeDialogs/>
            <NetworkDialogs/>
            <crate::pages::identities::IdentityDialogs/>
            <CreateDialogs/>
            <crate::pages::image_dialogs::ImageOpsHost/>
            <DeployDialog/>
            <BuildDialog/>
            <UpdateDialog/>
            <GrowDiskDialog/>
            <ConfirmModal/>
            <PromptModal/>
            <crate::palette::CommandPalette/>
            <crate::palette::ShortcutsDialog/>
            <Toasts/>
        </div>
    }
}
