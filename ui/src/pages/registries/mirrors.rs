use super::*;
use cd_models::BackendKind;

#[component]
pub(super) fn Mirrors() -> impl IntoView {
    let store = expect_context::<Store>();
    let panel = Panel::new(HUB.into());
    let lines = RwSignal::new(String::new());
    let loaded = RwSignal::new(false);
    let notice = RwSignal::new(String::new());
    let apply = move |save: Option<Vec<String>>| {
        let saving = save.is_some();
        notice.set(String::new());
        panel.send(Request::Mirrors { save }, move |response| {
            if let Response::Mirrors(list) = response {
                lines.set(list.join("\n"));
                loaded.set(true);
                if saving {
                    notice.set("Saved. Stop and start the built-in engine in Resources to apply changes.".into());
                }
            }
        });
    };
    let values = Memo::new(move |_| {
        lines
            .get()
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect::<Vec<_>>()
    });
    let busy = move || panel.busy.get();
    view! {
        <div class="card" id="engine-mirrors" tabindex="-1">
            <div class="reg-line"><h3>"Docker Hub mirrors"</h3></div>
            <Show when=move || store.rd.with(|r| r.kind==BackendKind::Bundled) && store.connected()
                fallback=||view!{<p class="muted">"Only the connected, built-in engine supports mirror editing. Manage external engines in their own settings."</p>}>
                <p class="muted">"One trusted HTTPS origin per line, in priority order. Clear all lines to remove mirrors. Health checks run from this desktop, not the engine."</p>
                <Show when=move || loaded.get()>
                    <textarea class="input mono" style="width:100%" rows=3 aria-label="Docker Hub mirrors" placeholder="https://mirror.example.com" disabled=busy prop:value=move || lines.get() on:input=move |ev| lines.set(event_target_value(&ev))></textarea>
                    {move || values.get().into_iter().map(|url| {
                        let host = url.strip_prefix("https://").unwrap_or_default().trim_end_matches('/').to_owned();
                        let valid = valid_host(&host);
                        view! {
                            <div class="reg-line">
                                <span class="mono">{url}</span>
                                <button class="btn sm" disabled=move || busy() || !valid on:click=move |_| {
                                    notice.set(String::new());
                                    panel.send_to(host.clone(), Request::Health, move |result| {
                                        if let Response::Message(value) = result { notice.set(value); }
                                    });
                                }>"Check health"</button>
                            </div>
                        }
                    }).collect_view()}
                </Show>
                <div class="reg-line">
                    <button class="btn" disabled=busy on:click=move |_| apply(None)>{move || if loaded.get() {"Reload"} else {"Load mirrors"}}</button>
                    <Show when=move || loaded.get()>
                        <button class="btn primary" disabled=busy on:click=move |_| apply(Some(values.get_untracked()))>"Save mirrors"</button>
                    </Show>
                </div>
                {panel.notice()}
                <Show when=move || !notice.get().is_empty()><div class="rd-note">{move || notice.get()}</div></Show>
            </Show>
        </div>
    }
}
