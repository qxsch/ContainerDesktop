//! Settings → Proxies and certificates: how the built-in engine of the full edition, and on Windows its new
//! containers, reach a corporate network.

use crate::{api, components::*, store::*};
use cd_models::engine_network::*;
use cd_models::{BackendKind, RdPhase};
use leptos::prelude::*;

fn date(unix: i64) -> String {
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(unix as f64 * 1000.0));
    date.to_iso_string().as_string().unwrap_or_default().chars().take(10).collect()
}

fn now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

/// The common name, or the whole subject when there is none.
fn common_name(subject: &str) -> String {
    subject
        .split(", ")
        .find_map(|part| part.strip_prefix("CN="))
        .unwrap_or(subject)
        .to_string()
}

/// Stops the built-in engine, waits until it is down and starts it again.
fn restart(store: Store, done: impl Fn() + 'static) {
    leptos::task::spawn_local(async move {
        store.toast(ToastKind::Info, "Restarting the built-in engine…");
        if let Err(e) = api::rd_stop().await {
            store.toast(ToastKind::Bad, e);
            return;
        }
        for _ in 0..180 {
            crate::demo_create::sleep(1000).await;
            if let Ok(rd) = api::rd_status().await {
                let stopped = rd.phase == RdPhase::Stopped && rd.busy.is_none();
                store.rd.set(rd);
                if stopped {
                    break;
                }
            }
        }
        start_engine(store);
        done();
    });
}

#[component]
pub fn EngineNetworkSettings() -> impl IntoView {
    let store = expect_context::<Store>();
    let available = move || store.rd.with(|r| r.kind == BackendKind::Bundled) && store.connected();
    view! {
        <div class="card engine-network" id="engine-network" style="margin-top:16px">
            <div class="card-head">
                <h3>"Proxies and certificates"</h3>
                <span class="hint">"built-in engine · corporate networks"</span>
            </div>
            <Show when=available fallback=move || view! {
                <p class="muted">{move || if store.rd.with(|r| r.kind == BackendKind::Bundled) {
                    "Start the built-in engine to edit its proxies and certificates."
                } else {
                    "Only the built-in engine of the full edition is configured here. Set the proxy and certificates of an external engine, such as Rancher Desktop, in its own settings."
                }}</p>
            }>
                <Editor/>
            </Show>
        </div>
    }
}

#[component]
fn Editor() -> impl IntoView {
    let store = expect_context::<Store>();
    let form = RwSignal::new(None::<EngineNetwork>);
    let saved = RwSignal::new(None::<EngineNetwork>);
    let busy = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let notice = RwSignal::new(String::new());
    let adding = RwSignal::new(false);
    let pasted = RwSignal::new(String::new());
    let restarting = RwSignal::new(false);

    let apply = move |save: Option<EngineNetwork>| {
        if busy.get_untracked() {
            return;
        }
        let saving = save.is_some();
        busy.set(true);
        error.set(String::new());
        notice.set(String::new());
        leptos::task::spawn_local(async move {
            let result = api::engine_network(save.as_ref()).await;
            if busy.is_disposed() {
                return;
            }
            busy.set(false);
            match result {
                Ok(network) => {
                    form.set(Some(network.clone()));
                    saved.set(Some(network));
                    if saving {
                        notice.set("Saved on the data disk. Restart the built-in engine to apply the changes.".into());
                    }
                }
                Err(e) => error.set(e),
            }
        });
    };
    apply(None);

    let edit = move |change: &dyn Fn(&mut EngineNetwork)| form.update(|f| if let Some(f) = f { change(f) });
    let field = move |read: fn(&EngineNetwork) -> String| move || form.with(|f| f.as_ref().map(read).unwrap_or_default());
    let proxy_error = move |read: fn(&EngineNetwork) -> String| {
        move || form.with(|f| f.as_ref().and_then(|f| valid_proxy(read(f).trim()).err()))
    };
    let no_proxy_error = move || form.with(|f| f.as_ref().and_then(|f| normalize_no_proxy(&f.no_proxy).err()));
    let invalid = move || {
        form.with(|f| {
            f.as_ref().is_none_or(|f| {
                valid_proxy(f.http_proxy.trim()).is_err()
                    || valid_proxy(f.https_proxy.trim()).is_err()
                    || normalize_no_proxy(&f.no_proxy).is_err()
            })
        })
    };
    let dirty = move || form.get() != saved.get();

    let add = move || {
        let text = pasted.get_untracked();
        if text.trim().is_empty() {
            return;
        }
        error.set(String::new());
        leptos::task::spawn_local(async move {
            match api::engine_certificates_parse(&text).await {
                Ok(list) => {
                    let mut added = 0;
                    form.update(|f| {
                        if let Some(f) = f {
                            for cert in list {
                                if !f.certificates.iter().any(|c| c.fingerprint == cert.fingerprint) {
                                    f.certificates.push(cert);
                                    added += 1;
                                }
                            }
                        }
                    });
                    pasted.set(String::new());
                    adding.set(false);
                    notice.set(match added {
                        0 => "These certificates are already in the list.".into(),
                        1 => "Added 1 certificate. Save to keep it.".into(),
                        n => format!("Added {n} certificates. Save to keep them."),
                    });
                }
                Err(e) => error.set(e),
            }
        });
    };

    let import = move |ev: leptos::ev::Event| {
        use wasm_bindgen::JsCast;
        let Some(input) = ev.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()) else { return };
        let Some(files) = input.files() else { return };
        let files: Vec<web_sys::File> = (0..files.length()).filter_map(|i| files.get(i)).collect();
        input.set_value("");
        leptos::task::spawn_local(async move {
            let mut text = pasted.get_untracked();
            for file in files {
                if let Ok(value) = wasm_bindgen_futures::JsFuture::from(file.text()).await {
                    if !text.is_empty() && !text.ends_with('\n') {
                        text.push('\n');
                    }
                    text.push_str(&value.as_string().unwrap_or_default());
                }
            }
            pasted.set(text);
        });
    };

    let toggle = move |read: fn(&EngineNetwork) -> bool, write: fn(&mut EngineNetwork, bool)| {
        view! {
            <button
                class=move || if form.with(|f| f.as_ref().is_some_and(read)) { "switch on" } else { "switch" }
                role="switch"
                aria-checked=move || if form.with(|f| f.as_ref().is_some_and(read)) { "true" } else { "false" }
                disabled=move || busy.get() || form.with(|f| f.as_ref().is_none_or(|f| !f.containers_supported))
                on:click=move |_| edit(&|f| { let value = !read(f); write(f, value) })
            ></button>
        }
    };

    view! {
        <Show when=move || form.with(|f| f.is_some()) fallback=move || view! {
            <p class="muted">{move || if busy.get() { "Reading the engine's settings…" } else { "" }}</p>
        }>
            <Show when=move || saved.with(|s| s.as_ref().is_some_and(|s| s.restart_needed))>
                <div class="rd-note warn" role="status">
                    <Icon name="alert" size=15/>
                    <span>"Saved settings wait for a restart of the built-in engine."</span>
                    <button class="btn sm" disabled=move || restarting.get() on:click=move |_| {
                        restarting.set(true);
                        restart(store, move || restarting.set(false));
                    }>{move || if restarting.get() { "Restarting…" } else { "Restart engine" }}</button>
                </div>
            </Show>

            <div class="net-section">
                <h4>"Proxy"</h4>
                <p class="field-hint">"The engine uses these for pulls, pushes and the images that builds start from. The address must be reachable from the engine's VM."</p>
                <div class="form-grid">
                    <label class="field">
                        <span class="field-label">"HTTP proxy"</span>
                        <input class="input mono" placeholder="http://proxy.corp.example:8080" spellcheck="false"
                            prop:value=field(|f| f.http_proxy.clone())
                            on:input=move |ev| { let v = event_target_value(&ev); edit(&|f| f.http_proxy = v.clone()) }/>
                        {move || proxy_error(|f| f.http_proxy.clone())().map(|e| view! { <span class="field-hint bad">{e}</span> })}
                    </label>
                    <label class="field">
                        <span class="field-label-row">
                            <span class="field-label">"HTTPS proxy"</span>
                            <button class="btn ghost sm" type="button"
                                disabled=move || form.with(|f| f.as_ref().is_none_or(|f| f.http_proxy.trim().is_empty() || f.http_proxy == f.https_proxy))
                                on:click=move |ev| { ev.prevent_default(); edit(&|f| f.https_proxy = f.http_proxy.clone()) }>"Same as HTTP"</button>
                        </span>
                        <input class="input mono" placeholder="http://proxy.corp.example:8080" spellcheck="false"
                            prop:value=field(|f| f.https_proxy.clone())
                            on:input=move |ev| { let v = event_target_value(&ev); edit(&|f| f.https_proxy = v.clone()) }/>
                        {move || proxy_error(|f| f.https_proxy.clone())().map(|e| view! { <span class="field-hint bad">{e}</span> })}
                    </label>
                    <label class="field span-2">
                        <span class="field-label">"Bypass the proxy for"</span>
                        <input class="input mono" placeholder="localhost,127.0.0.1,.corp.example,10.0.0.0/8" spellcheck="false"
                            prop:value=field(|f| f.no_proxy.clone())
                            on:input=move |ev| { let v = event_target_value(&ev); edit(&|f| f.no_proxy = v.clone()) }/>
                        {move || match no_proxy_error() {
                            Some(e) => view! { <span class="field-hint bad">{e}</span> }.into_any(),
                            None => view! { <span class="field-hint">"Hosts, domains starting with a dot, IP ranges and *, separated by commas."</span> }.into_any(),
                        }}
                    </label>
                </div>
            </div>

            <div class="net-section">
                <div class="row-between">
                    <h4>"Trusted CA certificates"
                        <span class="count">{move || form.with(|f| f.as_ref().map_or(0, |f| f.certificates.len()))}</span>
                    </h4>
                    <button class="btn sm" disabled=busy on:click=move |_| adding.update(|a| *a = !*a)>
                        <Icon name="plus" size=14/>"Add certificate"
                    </button>
                </div>
                <p class="field-hint">"The engine trusts these in addition to the public roots, for example the root of a TLS-inspecting proxy or of an internal registry."</p>
                <Show when=move || adding.get()>
                    <div class="net-add">
                        <textarea class="input area" rows=6 spellcheck="false" aria-label="PEM certificates"
                            placeholder="-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"
                            prop:value=move || pasted.get() on:input=move |ev| pasted.set(event_target_value(&ev))></textarea>
                        <div class="reg-line">
                            <label class="btn sm">
                                <Icon name="upload" size=14/>"Import file…"
                                <input type="file" accept=".crt,.pem,.cer" multiple class="sr-only" on:change=import/>
                            </label>
                            <span class="faint">"PEM, one or more certificates"</span>
                            <span style="flex:1"></span>
                            <button class="btn ghost sm" on:click=move |_| { adding.set(false); pasted.set(String::new()); }>"Cancel"</button>
                            <button class="btn primary sm" disabled=move || pasted.with(|p| p.trim().is_empty()) on:click=move |_| add()>"Add"</button>
                        </div>
                    </div>
                </Show>
                {move || {
                    let certificates = form.with(|f| f.as_ref().map(|f| f.certificates.clone()).unwrap_or_default());
                    if certificates.is_empty() {
                        return view! { <p class="muted net-empty">"No certificates added. The engine trusts the public roots only."</p> }.into_any();
                    }
                    view! {
                        <div class="table-wrap">
                            <table class="table compact">
                                <thead><tr><th>"Certificate"</th><th>"Issued by"</th><th>"Expires"</th><th>"SHA-256"</th><th></th></tr></thead>
                                <tbody>
                                    {certificates.into_iter().map(|cert| {
                                        let expired = cert.not_after > 0 && cert.not_after < now();
                                        let soon = !expired && cert.not_after > 0 && cert.not_after < now() + 30 * 86400;
                                        let fingerprint = cert.fingerprint.clone();
                                        let short: String = cert.fingerprint.chars().take(23).collect();
                                        let self_signed = cert.subject == cert.issuer;
                                        view! {
                                            <tr class="row">
                                                <td><span class="names" title=cert.subject.clone()>
                                                    <strong>{common_name(&cert.subject)}</strong>
                                                    <span class="faint">{if cert.authority { "Certificate authority" } else { "Not a CA certificate" }}</span>
                                                </span></td>
                                                <td title=cert.issuer.clone()>{if self_signed { "Self-signed".to_string() } else { common_name(&cert.issuer) }}</td>
                                                <td>
                                                    {if cert.not_after > 0 { date(cert.not_after) } else { "—".into() }}
                                                    {expired.then(|| view! { <span class="badge bad" style="margin-left:6px">"expired"</span> })}
                                                    {soon.then(|| view! { <span class="badge warn" style="margin-left:6px">"soon"</span> })}
                                                </td>
                                                <td class="mono" title=cert.fingerprint.clone()>{format!("{short}…")}</td>
                                                <td class="right">
                                                    <button class="btn ghost icon-only sm" title="Remove" aria-label=format!("Remove {}", common_name(&cert.subject))
                                                        disabled=busy
                                                        on:click=move |_| edit(&|f| f.certificates.retain(|c| c.fingerprint != fingerprint))>
                                                        <Icon name="trash" size=14/>
                                                    </button>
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

            <div class="net-section">
                <h4>"New containers"</h4>
                <Show when=move || form.with(|f| f.as_ref().is_some_and(|f| !f.containers_supported))>
                    <p class="field-hint">"On macOS the engine's socket reaches the Mac untouched, so containers are not changed. Set proxies in ~/.docker/config.json to have the docker CLI pass them on."</p>
                </Show>
                <div class="stack net-toggles">
                    <div class="row-between">
                        <span class="names"><strong>"Pass the proxy to new containers"</strong>
                            <span class="faint">"HTTP_PROXY, HTTPS_PROXY and NO_PROXY, in both spellings, unless the container sets its own."</span></span>
                        {toggle(|f| f.container_proxy, |f, v| f.container_proxy = v)}
                    </div>
                    <div class="row-between">
                        <span class="names"><strong>"Trust these certificates in new containers"</strong>
                            <span class="faint">"Mounts the engine's CA bundle read-only at /etc/ssl/certs/ca-certificates.crt and sets SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE and CURL_CA_BUNDLE, unless the container mounts or sets its own."</span></span>
                        {toggle(|f| f.container_certificates, |f, v| f.container_certificates = v)}
                    </div>
                </div>
            </div>

            <div class="reg-line net-actions">
                <span class="faint">"Kept on the data disk, so updates keep them. They apply when the engine starts."</span>
                <span style="flex:1"></span>
                <button class="btn" disabled=move || busy.get() || !dirty() on:click=move |_| form.set(saved.get_untracked())>"Revert"</button>
                <button class="btn" disabled=busy on:click=move |_| apply(None)>"Reload"</button>
                <button class="btn primary" disabled=move || busy.get() || !dirty() || invalid() on:click=move |_| apply(form.get_untracked())>
                    {move || if busy.get() { "Saving…" } else { "Save" }}
                </button>
            </div>
        </Show>
        <Show when=move || !notice.get().is_empty()><div class="rd-note" role="status">{move || notice.get()}</div></Show>
        <Show when=move || !error.get().is_empty()><div class="rd-note warn" role="alert">{move || error.get()}</div></Show>
    }
}
