use crate::api;
use crate::components::Icon;
use crate::pages::scanners::ToolRow;
use crate::store::{Store, ToastKind};
use cd_models::*;
use leptos::prelude::*;

#[component]
pub fn Diagnostics() -> impl IntoView {
    let store = expect_context::<Store>();
    let overview: RwSignal<Option<DiagnosticsOverview>> = RwSignal::new(None);
    let telemetry: RwSignal<Option<TelemetryStatus>> = RwSignal::new(None);
    let tools: RwSignal<Vec<LocalToolStatus>> = RwSignal::new(Vec::new());
    let error = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let bundle: RwSignal<Option<SupportBundleResult>> = RwSignal::new(None);
    let include_networks = RwSignal::new(false);
    let include_kubernetes = RwSignal::new(false);
    let endpoint = RwSignal::new(String::new());
    let enabled = RwSignal::new(false);
    let traces = RwSignal::new(true);
    let metrics = RwSignal::new(false);
    let logs = RwSignal::new(false);
    let sample_percent = RwSignal::new("10".to_string());

    let refresh = move || {
        busy.set(true);
        leptos::task::spawn_local(async move {
            match api::diagnostics_overview().await {
                Ok(value) => {
                    error.set(String::new());
                    overview.set(Some(value));
                }
                Err(message) => error.set(message),
            }
            match api::telemetry_status().await {
                Ok(status) => {
                    endpoint.set(status.config.endpoint.clone());
                    enabled.set(status.config.enabled);
                    traces.set(status.config.export_traces);
                    metrics.set(status.config.export_metrics);
                    logs.set(status.config.export_logs);
                    sample_percent.set(status.config.sample_percent.to_string());
                    telemetry.set(Some(status));
                }
                Err(message) => error.update(|current| {
                    if !current.is_empty() {
                        current.push_str(" · ");
                    }
                    current.push_str(&format!("Telemetry status: {message}"));
                }),
            }
            let mut found = Vec::new();
            let mut tool_errors = Vec::new();
            for name in ["helm", "syft", "trivy", "grype"] {
                match api::local_tool_status(name).await {
                    Ok(status) => found.push(status),
                    Err(message) => tool_errors.push(format!("{name}: {message}")),
                }
            }
            tools.set(found);
            if !tool_errors.is_empty() {
                error.update(|current| {
                    if !current.is_empty() {
                        current.push_str(" · ");
                    }
                    current.push_str(&tool_errors.join(" · "));
                });
            }
            busy.set(false);
        });
    };
    Effect::new(move |_| refresh());

    let create_bundle = move |_| {
        busy.set(true);
        error.set(String::new());
        let options = SupportBundleOptions {
            include_networks: include_networks.get_untracked(),
            include_kubernetes: include_kubernetes.get_untracked(),
        };
        leptos::task::spawn_local(async move {
            match api::diagnostics_export(&options).await {
                Ok(result) => bundle.set(Some(result)),
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };

    let save_telemetry = move |_| {
        let sample = sample_percent.get_untracked().parse::<u8>();
        let Ok(sample_percent) = sample else {
            error.set("Sampling must be a whole number from 0 to 100.".into());
            return;
        };
        if sample_percent > 100 {
            error.set("Sampling must be a whole number from 0 to 100.".into());
            return;
        }
        let config = TelemetryConfig {
            enabled: enabled.get_untracked(),
            endpoint: endpoint.get_untracked().trim().to_string(),
            export_traces: traces.get_untracked(),
            export_metrics: metrics.get_untracked(),
            export_logs: logs.get_untracked(),
            sample_percent,
        };
        busy.set(true);
        error.set(String::new());
        leptos::task::spawn_local(async move {
            match api::telemetry_configure(&config).await {
                Ok(status) => {
                    telemetry.set(Some(status));
                    store.toast(ToastKind::Ok, "Telemetry settings saved");
                }
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };

    let test_telemetry = move |_| {
        let sample = sample_percent.get_untracked().parse::<u8>();
        let Ok(sample_percent) = sample else {
            error.set("Sampling must be a whole number from 0 to 100.".into());
            return;
        };
        if sample_percent > 100 {
            error.set("Sampling must be a whole number from 0 to 100.".into());
            return;
        }
        let config = TelemetryConfig {
            enabled: true,
            endpoint: endpoint.get_untracked().trim().to_string(),
            export_traces: traces.get_untracked(),
            export_metrics: metrics.get_untracked(),
            export_logs: logs.get_untracked(),
            sample_percent,
        };
        busy.set(true);
        error.set(String::new());
        leptos::task::spawn_local(async move {
            match api::telemetry_test(&config).await {
                Ok(()) => store.toast(ToastKind::Ok, "OTLP endpoint accepted the test event"),
                Err(message) => error.set(message),
            }
            busy.set(false);
        });
    };

    view! {
        <div class="page fill diagnostics-page">
            <div class="page-head">
                <div class="page-title">
                    <h1>"Diagnostics"</h1>
                    <p class="muted">"Inspect recent activity, optional analysis tools, support bundles and telemetry."</p>
                </div>
                <button class="btn" disabled=move || busy.get() on:click=move |_| refresh()>
                    <Icon name="refresh" size=15/>"Refresh"
                </button>
            </div>
            {move || (!error.get().is_empty()).then(|| view! { <div class="diagnostic-error"><Icon name="alert" size=15/>{error.get()}</div> })}
            <div class="grid cols-3 diagnostics-summary">
                {move || overview.get().map(|info| view! {
                    <div class="card diagnostic-stat">
                        <span class="muted">"Application"</span><strong>{info.app_version}</strong><span>{info.backend_status}</span>
                    </div>
                    <div class="card diagnostic-stat">
                        <span class="muted">"Container engine"</span>
                        <strong>{if info.engine_connected { "Connected" } else { "Disconnected" }}</strong>
                        <span>{if info.engine_version.is_empty() { "Version unavailable".to_string() } else { info.engine_version }}</span>
                    </div>
                    <div class="card diagnostic-stat">
                        <span class="muted">"Telemetry"</span>
                        <strong>{if telemetry.with(|value| value.as_ref().map(|s| s.config.enabled).unwrap_or(false)) { "Enabled" } else { "Off" }}</strong>
                        <span>{telemetry.with(|value| value.as_ref().map(|s| format!("{} exported · {} dropped", s.exported, s.dropped)).unwrap_or_else(|| "Not configured".into()))}</span>
                    </div>
                })}
            </div>

            <section class="card">
                <div class="card-head"><h3>"Recent activity"</h3><span class="hint">"Local diagnostic events"</span></div>
                {move || overview.with(|value| value.as_ref().map(|info| {
                    if info.events.is_empty() {
                        view! { <p class="muted diagnostic-empty">"No diagnostic events have been recorded yet."</p> }.into_any()
                    } else {
                        view! {
                            <div class="table-wrap diagnostic-table"><table class="table">
                                <thead><tr><th>"Time (Unix)"</th><th>"Operation"</th><th>"Status"</th><th>"Duration"</th></tr></thead>
                                <tbody>{info.events.iter().map(|event| view! {
                                    <tr class="row">
                                        <td class="mono">{event.timestamp.clone()}</td>
                                        <td>{event.operation.clone()}</td>
                                        <td><span class=if event.status == "ok" { "badge ok" } else { "badge warn" }>{event.status.clone()}</span></td>
                                        <td class="num">{format!("{} ms", event.duration_ms)}</td>
                                    </tr>
                                }).collect_view()}</tbody>
                            </table></div>
                        }.into_any()
                    }
                }))}
            </section>

            <section class="card">
                <div class="card-head"><h3>"Local tools"</h3><span class="hint">"Syft, Trivy and Grype download on first use, checked against pinned SHA-256 checksums. Helm comes from PATH."</span></div>
                <div class="diagnostic-tools">
                    {move || tools.get().into_iter().map(|tool| {
                        let on_change = Callback::new(move |status: LocalToolStatus| tools.update(|list| {
                            if let Some(t) = list.iter_mut().find(|t| t.name == status.name) {
                                *t = status;
                            }
                        }));
                        view! { <ToolRow status=tool on_change=on_change/> }
                    }).collect_view()}
                </div>
            </section>

            <section class="card">
                <div class="card-head"><h3>"Support bundle"</h3><span class="hint">"Creates a reviewable folder; nothing is uploaded."</span></div>
                <p class="muted">"The bundle includes app and engine metadata plus recent activity. Optional network and Kubernetes content contains aggregate counts only."</p>
                <div class="diagnostic-controls">
                    <label class="check"><input type="checkbox" prop:checked=move || include_networks.get() on:change=move |ev| include_networks.set(event_target_checked(&ev))/><span>"Include network aggregate counts"</span></label>
                    <label class="check"><input type="checkbox" prop:checked=move || include_kubernetes.get() on:change=move |ev| include_kubernetes.set(event_target_checked(&ev))/><span>"Include Kubernetes aggregate counts"</span></label>
                    <button class="btn primary" disabled=move || busy.get() on:click=create_bundle>"Create support bundle"</button>
                </div>
                {move || bundle.get().map(|result| view! {
                    <div class="bundle-result">
                        <span><strong>"Created: "</strong><code>{result.path.clone()}</code></span>
                        <span>{format!("{} files", result.files.len())}</span>
                        <button class="btn sm" on:click=move |_| {
                            let path = result.path.clone();
                            leptos::task::spawn_local(async move {
                                if let Err(message) = api::reveal_path(&path).await { store.toast(ToastKind::Bad, message); }
                            });
                        }><Icon name="folder" size=14/>"Review folder"</button>
                        {(!result.warnings.is_empty()).then(|| view! { <span class="muted">{result.warnings.join(" · ")}</span> })}
                    </div>
                })}
            </section>

            <section class="card">
                <div class="card-head"><h3>"OpenTelemetry export"</h3><span class="hint">"Opt-in OTLP/HTTP JSON"</span></div>
                <p class="muted">"Telemetry is off by default. Configure a trusted collector endpoint; exported event details are minimized."</p>
                <div class="diagnostic-telemetry">
                    <label class="check"><input type="checkbox" prop:checked=move || enabled.get() on:change=move |ev| enabled.set(event_target_checked(&ev))/><span>"Enable telemetry export"</span></label>
                    <label class="field"><span class="field-label">"OTLP base endpoint"</span><input class="input" placeholder="https://collector.example/v1" prop:value=move || endpoint.get() on:input=move |ev| endpoint.set(event_target_value(&ev))/></label>
                    <div class="diagnostic-controls">
                        <label class="check"><input type="checkbox" prop:checked=move || traces.get() on:change=move |ev| traces.set(event_target_checked(&ev))/><span>"Traces"</span></label>
                        <label class="check"><input type="checkbox" prop:checked=move || metrics.get() on:change=move |ev| metrics.set(event_target_checked(&ev))/><span>"Metrics"</span></label>
                        <label class="check"><input type="checkbox" prop:checked=move || logs.get() on:change=move |ev| logs.set(event_target_checked(&ev))/><span>"Logs"</span></label>
                        <label class="field sample-field"><span class="field-label">"Sampling %"</span><input class="input" type="number" min="0" max="100" prop:value=move || sample_percent.get() on:input=move |ev| sample_percent.set(event_target_value(&ev))/></label>
                    </div>
                    <div class="diagnostic-controls">
                        <button class="btn" disabled=move || busy.get() on:click=test_telemetry>"Test endpoint"</button>
                        <button class="btn primary" disabled=move || busy.get() on:click=save_telemetry>"Save settings"</button>
                    </div>
                    {move || telemetry.with(|value| value.as_ref().filter(|status| !status.last_error.is_empty()).map(|status| view! { <div class="diagnostic-error">{status.last_error.clone()}</div> }))}
                </div>
            </section>
        </div>
    }
}
