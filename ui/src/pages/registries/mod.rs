//! Registry access is independent of the engine until the user pulls or pushes.

mod browse;
mod inspect;
mod mirrors;

use crate::{api, components::*, store::*};
use cd_models::{registry::*, ImageSummary, UpdateState};
use leptos::prelude::*;
use serde::Serialize;

#[derive(Serialize)]
struct Args {
    host: String,
    request: Request,
}

async fn call(host: String, request: Request) -> Result<Response, String> {
    api::call("registry_action", &Args { host, request }).await
}

#[component]
pub fn ImagesWorkspace(children: ChildrenFn) -> impl IntoView {
    let store = expect_context::<Store>();
    on_cleanup(move || { store.push_image.try_set(None); });
    crate::pages::image_updates::watch(store, expect_context::<crate::pages::image_ops::ImageOps>());
    let view_is = move |v: ImagesView| store.images_view.get() == v;
    let pick = move |v: ImagesView| {
        if v != ImagesView::Registries {
            store.push_image.set(None);
        }
        store.images_view.set(v);
    };
    let available = move || store.image_updates.with(|l| l.iter().filter(|u| u.state == UpdateState::Available).count());
    let tabs = [(ImagesView::Local, "local-tab", "Local"), (ImagesView::Updates, "updates-tab", "Updates"), (ImagesView::Registries, "registries-tab", "Registries")];
    let selected = move || tabs.iter().position(|(v, _, _)| view_is(*v)).unwrap_or_default();
    let navigate = move |ev: web_sys::KeyboardEvent| {
        let next = match ev.key().as_str() {
            "Home" => 0,
            "End" => tabs.len() - 1,
            "ArrowLeft" => (selected() + tabs.len() - 1) % tabs.len(),
            "ArrowRight" => (selected() + 1) % tabs.len(),
            _ => return,
        };
        ev.prevent_default();
        pick(tabs[next].0);
        if let Some(tab) = document().get_element_by_id(tabs[next].1).and_then(|el| wasm_bindgen::JsCast::dyn_into::<web_sys::HtmlElement>(el).ok()) {
            let _ = tab.focus();
        }
    };
    view! {
        <div class="tabs images-tabs" role="tablist" aria-label="Images" on:keydown=navigate>
            {tabs.into_iter().map(|(v, id, label)| view! {
                <button role="tab" id=id aria-controls="images-panel" tabindex=move || if view_is(v) { 0 } else { -1 }
                    aria-selected=move || view_is(v).to_string() class:on=move || view_is(v) on:click=move |_| pick(v)>
                    {label}
                    {move || (v == ImagesView::Updates && available() > 0).then(|| view! { <span class="count" title="Images with a newer build in their registry">{available()}</span> })}
                </button>
            }).collect_view()}
        </div>
        <div role="tabpanel" id="images-panel" aria-labelledby=move || tabs[selected()].1>
        {move || match store.images_view.get() {
            ImagesView::Registries => view! {
                <div class="page">
                    {page_head("Registries", "Browse remote images without pulling them into the engine", ())}
                    <RegistryPanel browse=true/>
                </div>
            }.into_any(),
            ImagesView::Updates => view! { <crate::pages::image_updates::Updates/> }.into_any(),
            ImagesView::Local => children().into_any(),
        }}
        </div>
    }
}

#[component]
pub fn PushButton(image: ImageSummary) -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <button class="btn ghost icon-only sm" title="Push to a registry" on:click=move |_| {
            store.push_image.set(Some(image.clone()));
            store.images_view.set(ImagesView::Registries);
        }><Icon name="upload" size=15/></button>
    }
}

#[component]
pub fn RegistrySettings() -> impl IntoView {
    view! {
        <div class="registry" style="margin-top:16px">
            <RegistryPanel browse=false/>
            <mirrors::Mirrors/>
        </div>
    }
}

const HOSTS: &str = "cd.registry.hosts";
const SELECTED: &str = "cd.registry.selected";

fn preset(host: &str) -> Option<(&'static str, &'static str)> {
    PRESETS.into_iter().find(|(h, _, _)| *h == host).map(|(_, label, ns)| (label, ns))
}

#[component]
fn RegistryPanel(browse: bool) -> impl IntoView {
    let store = expect_context::<Store>();
    let mut saved: Vec<_> = load_pref(HOSTS)
        .unwrap_or_default()
        .lines()
        .filter(|h| valid_host(h) && preset(h).is_none())
        .map(str::to_string)
        .collect();
    saved.sort();
    saved.dedup();
    let selected = load_pref(SELECTED)
        .filter(|h| preset(h).is_some() || saved.contains(h))
        .unwrap_or_else(|| HUB.into());
    let hosts = RwSignal::new(saved);
    let host = RwSignal::new(selected);
    let account_changed = RwSignal::new(());
    let custom = RwSignal::new(String::new());
    let adding = RwSignal::new(false);
    let select = move |value: String| {
        save_pref(SELECTED, &value);
        host.set(value);
    };
    let add = move |_| {
        let value = custom.get_untracked().trim().to_ascii_lowercase();
        if !valid_host(&value) {
            return;
        }
        if preset(&value).is_none() && !hosts.with_untracked(|list| list.contains(&value)) {
            hosts.update(|list| {
                list.push(value.clone());
                save_pref(HOSTS, &list.join("\n"));
            });
        }
        custom.set(String::new());
        adding.set(false);
        select(value);
    };
    let remove = move |_| {
        let value = host.get_untracked();
        hosts.update(|list| {
            list.retain(|h| *h != value);
            save_pref(HOSTS, &list.join("\n"));
        });
        select(HUB.into());
        store.run(async move {
            call(value, Request::UseDocker)
                .await
                .map(|_| "Registry removed from this list. Docker credentials are unchanged.".into())
        });
    };
    view! {
        <div class="registry">
            <div class="card">
                <div class="reg-line">
                    <h3>"Registry"</h3>
                    <select class="input" aria-label="Registry" on:change=move |ev| select(event_target_value(&ev))>
                        {PRESETS.into_iter().map(|(h,label,_)| view! {
                            <option value=h prop:selected=move || host.get()==h>{label}</option>
                        }).collect_view()}
                        {move || hosts.get().into_iter().map(|h| {
                            let value = h.clone();
                            view! { <option value=h.clone() prop:selected=move || host.get()==value>{h.clone()}</option> }
                        }).collect_view()}
                    </select>
                    <button class="btn" on:click=move |_| adding.update(|v| *v=!*v)><Icon name="plus" size=15/>"Add registry"</button>
                    <Show when=move || preset(&host.get()).is_none()>
                        <button class="btn ghost" on:click=remove>"Remove"</button>
                    </Show>
                </div>
                <Show when=move || adding.get()>
                    <div class="reg-line">
                        <span class="muted">"https://"</span>
                        <input class="input" aria-label="Private registry host" placeholder="registry.example.com:5000" prop:value=move || custom.get() on:input=move |ev| custom.set(event_target_value(&ev))/>
                        <button class="btn primary" disabled=move || !valid_host(&custom.get().trim().to_ascii_lowercase()) on:click=add>"Add host"</button>
                    </div>
                </Show>
                {move || view! { <Account host=host.get() account_changed=account_changed/> }}
            </div>
            {move || browse.then(|| {
                account_changed.track();
                view! { <browse::Browser host=host.get()/> }
            })}
        </div>
    }
}

#[derive(Clone, Copy)]
struct Panel {
    host: StoredValue<String>,
    busy: RwSignal<bool>,
    error: RwSignal<String>,
}

impl Panel {
    fn new(host: String) -> Self {
        Self {
            host: StoredValue::new(host),
            busy: RwSignal::new(false),
            error: RwSignal::new(String::new()),
        }
    }

    fn send(self, request: Request, receive: impl FnOnce(Response) + 'static) {
        self.send_to(self.host.get_value(), request, receive)
    }

    fn send_to(self, host: String, request: Request, receive: impl FnOnce(Response) + 'static) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        self.error.set(String::new());
        leptos::task::spawn_local(async move {
            let response = call(host, request).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            match response {
                Ok(result) => receive(result),
                Err(message) => self.error.set(message),
            }
        });
    }

    fn notice(self) -> impl IntoView {
        view! {
            <Show when=move || self.busy.get()><div class="rd-note" role="status">"Contacting registry…"</div></Show>
            <Show when=move || !self.error.get().is_empty()><div class="rd-note warn" role="alert">{move || self.error.get()}</div></Show>
        }
    }
}

#[component]
fn Account(host: String, account_changed: RwSignal<()>) -> impl IntoView {
    let panel = Panel::new(host.clone());
    let status = RwSignal::new(String::new());
    let health = RwSignal::new(String::new());
    let login = RwSignal::new(false);
    let username = RwSignal::new(String::new());
    let secret = RwSignal::new(String::new());
    let change = move |request| {
        let changed = !matches!(request, Request::Status | Request::Health);
        health.set(String::new());
        panel.send(request, move |reply| match reply {
            Response::Status(label) => {
                status.set(label);
                login.set(false);
                username.set(String::new());
                secret.set(String::new());
                if changed {
                    account_changed.set(());
                }
            }
            Response::Message(message) => health.set(message),
            _ => {}
        });
    };
    change(Request::Status);
    let submit = move |_| {
        let password = secret.get_untracked();
        secret.set(String::new());
        change(Request::Login {
            username: username.get_untracked().trim().into(),
            secret: password,
        });
    };
    view! {
        <div class="reg-line">
            <strong class="mono">{host}</strong>
            <span class="badge">{move || status.get()}</span>
            <button class="btn sm" disabled=move || panel.busy.get() on:click=move |_| {
                secret.set(String::new());
                login.update(|v| *v=!*v);
            }>{move || if login.get() {"Cancel"} else {"Log in"}}</button>
            <button class="btn sm" disabled=move || panel.busy.get() on:click=move |_| change(Request::Logout)>"Log out / anonymous"</button>
            <button class="btn sm" disabled=move || panel.busy.get() on:click=move |_| change(Request::UseDocker)>"Use Docker"</button>
            <button class="btn sm" disabled=move || panel.busy.get() on:click=move |_| change(Request::Health)>"Check health"</button>
        </div>
        <Show when=move || login.get()>
            <div class="reg-line">
                <input class="input" aria-label="Username" placeholder="Username" autocomplete="off" prop:value=move || username.get() on:input=move |ev| username.set(event_target_value(&ev))/>
                <input class="input" type="password" aria-label="Password or token" placeholder="Password or token" autocomplete="new-password" prop:value=move || secret.get() on:input=move |ev| secret.set(event_target_value(&ev))/>
                <button class="btn primary" disabled=move || username.get().trim().is_empty() || secret.get().is_empty() || panel.busy.get() on:click=submit>"Use for this session"</button>
            </div>
            <p class="muted">"Credentials stay in memory for this host and are checked on access. Logging out here does not sign out the Docker CLI."</p>
        </Show>
        <details>
            <summary>"Cloud and Docker credentials"</summary>
            <p class="muted">"Use Docker reads the configured credential helper for this exact host (including ECR and Google Cloud helpers), then the default store or existing Docker credentials. Sign in with your provider first. For Azure Container Registry, add the .azurecr.io host and use Docker credentials or a session token. No provider CLI is run by the app."</p>
        </details>
        {panel.notice()}
        <Show when=move || !health.get().is_empty()><div class="rd-note">{move || health.get()}</div></Show>
    }
}
