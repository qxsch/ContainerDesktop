use super::*;
use crate::fmt;

#[component]
pub(super) fn Inspector(host: String, repository: String, reference: String) -> impl IntoView {
    let panel = Panel::new(host);
    let title = format!("{}/{} · {}", panel.host.get_value(), repository, reference);
    let repository = StoredValue::new(repository);
    let original = StoredValue::new(reference.clone());
    let manifest = RwSignal::new(None::<Manifest>);
    let links = RwSignal::new(None::<(Vec<Descriptor>, String)>);
    let files = RwSignal::new(None::<(String, Vec<File>)>);
    let text = RwSignal::new(None::<(String, String)>);
    let busy = move || panel.busy.get();
    let inspect = move |reference: String| {
        panel.send(
            Request::Inspect {
                repository: repository.get_value(),
                reference,
            },
            move |result| {
                if let Response::Inspect(value) = result {
                    manifest.set(Some(value));
                    links.set(None);
                    files.set(None);
                    text.set(None);
                }
            },
        );
    };
    inspect(reference);
    let browse = move |digest: String, path: Option<String>| {
        text.set(None);
        if path.is_none() || path.as_deref() == Some("") {
            files.set(None);
        }
        let label = path.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| digest.clone());
        panel.send(
            Request::Files {
                repository: repository.get_value(),
                digest: digest.clone(),
                path,
            },
            move |result| match result {
                Response::Files(items) => files.set(Some((digest, items))),
                Response::Preview(content) => text.set(Some((label, content))),
                _ => {}
            },
        );
    };
    let descriptors = move |items: Vec<Descriptor>, layers: bool| {
        view! {
            <div class="reg-list">
                {items.into_iter().map(|item| {
                    let digest = item.digest.clone();
                    let artifact = !item.label.contains(".tar") && !item.label.contains("rootfs");
                    let action = if !layers { "Inspect" } else if artifact { "View payload" } else { "Browse files" };
                    view! {
                        <div class="reg-line">
                            <span class="names"><strong>{item.label}</strong><span class="reg-digest mono">{item.digest}</span></span>
                            <span class="muted">{fmt::bytes_si(item.size as f64)}</span>
                            <button class="btn sm" disabled=busy on:click=move |_| {
                                if layers { browse(digest.clone(), artifact.then(String::new)); } else { inspect(digest.clone()); }
                            }>{action}</button>
                        </div>
                    }
                }).collect_view()}
            </div>
        }
    };
    view! {
        <div class="card">
            <div class="reg-line">
                <h3 class="reg-digest">{title}</h3>
                <button class="btn sm" disabled=busy on:click=move |_| inspect(original.get_value())>"Reload original"</button>
            </div>
            {panel.notice()}
            {move || manifest.get().map(|value| {
                let digest = value.digest.clone();
                view! {
                    <p class="mono reg-digest">{value.digest}</p>
                    <details><summary>"Manifest JSON"</summary><pre>{value.manifest}</pre></details>
                    {value.config.map(|config|view! { <details><summary>"Image config"</summary><pre>{config}</pre></details> })}
                    {(!value.platforms.is_empty()).then(||view! {
                        <h4>"Platforms and attached manifests"</h4>{descriptors(value.platforms,false)}
                    })}
                    {(!value.layers.is_empty()).then(||view! {
                        <h4>"Layers and payloads"</h4>
                        <span class="muted">"Only the selected blob downloads. Layer files show changes, not a merged filesystem. Limit: 128 MiB compressed, 512 MiB expanded."</span>
                        {descriptors(value.layers,true)}
                    })}
                    <div class="reg-line">
                        <h4>"Signatures and attestations"</h4>
                        <button class="btn sm" disabled=busy on:click=move |_| {
                            panel.send(Request::Referrers {repository:repository.get_value(),digest:digest.clone()}, move |result| {
                                if let Response::Referrers(items,note) = result {links.set(Some((items,note)));}
                            });
                        }>"Find artifacts"</button>
                        <span class="badge warn">"Not verified"</span>
                    </div>
                }
            })}
            {move || links.get().map(|(items,note)|view! {
                <span class="muted">{note}</span>
                {items.is_empty().then(||view!{<p class="muted">"No artifacts returned for this digest."</p>})}
                {descriptors(items,false)}
            })}
            {move || files.get().map(|(digest,items)| {
                let search = RwSignal::new(String::new());
                let limit = RwSignal::new(150);
                let selected = StoredValue::new(digest.clone());
                view! {
                    <h4>"Layer files"</h4>
                    <p class="reg-digest mono">{digest}</p>
                    <div class="reg-line">
                        <input class="input" placeholder="Filter by path" aria-label="Filter layer files" on:input=move |ev| { search.set(event_target_value(&ev)); limit.set(150); }/>
                        <span class="muted">"Preview text up to 64 KiB by downloading the layer again."</span>
                    </div>
                    <div class="reg-list">
                        {move || {
                            let query = search.get();
                            let filtered:Vec<_> = items.iter().filter(|f| f.path.contains(&query)).collect();
                            let count = filtered.len();
                            view! {
                                <span class="muted">{format!("{count} matching entries")}</span>
                                {filtered.into_iter().take(limit.get()).map(|f| {
                                    let path = f.path.clone();
                                    view! {
                                        <div class="reg-line">
                                            <span class="mono">{f.path.clone()}</span>
                                            <span class="muted">{format!("{} · {}", f.kind,fmt::bytes_si(f.size as f64))}</span>
                                            {f.readable.then(||view!{<button class="btn sm" disabled=busy on:click=move |_| browse(selected.get_value(),Some(path.clone()))>"Preview"</button>})}
                                        </div>
                                    }
                                }).collect_view()}
                                {(count>limit.get()).then(||view!{<button class="btn" on:click=move |_| limit.update(|v| *v+=150)>"Show more"</button>})}
                            }
                        }}
                    </div>
                }
            })}
            {move || text.get().map(|(name,content)|view!{<h4 class="reg-digest">{name}</h4><pre>{content}</pre>})}
        </div>
    }
}
