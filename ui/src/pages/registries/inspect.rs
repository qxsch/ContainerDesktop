use super::*;
use crate::fmt;

#[derive(Clone)]
struct Files {
    layers: Vec<String>,
    entries: Vec<File>,
    merged: bool,
}

fn image_layer(item: &Descriptor) -> bool {
    item.label.contains(".tar") || item.label.contains("rootfs")
}

#[component]
pub(super) fn Inspector(host: String, repository: String, reference: String) -> impl IntoView {
    let panel = Panel::new(host);
    let title = format!("{}/{} · {}", panel.host.get_value(), repository, reference);
    let repository = StoredValue::new(repository);
    let original = StoredValue::new(reference.clone());
    let manifest = RwSignal::new(None::<Manifest>);
    let links = RwSignal::new(None::<(Vec<Descriptor>, String)>);
    let files = RwSignal::new(None::<Files>);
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
                Response::Files(entries) => files.set(Some(Files { layers: vec![digest], entries, merged: false })),
                Response::Preview(content) => text.set(Some((label, content))),
                _ => {}
            },
        );
    };
    let filesystem = move |_| {
        let layers: Vec<_> = manifest.with_untracked(|m| m.iter().flat_map(|m| m.layers.iter().map(|l| l.digest.clone())).collect());
        text.set(None);
        files.set(None);
        panel.send(Request::Filesystem { repository: repository.get_value(), layers: layers.clone() }, move |result| {
            if let Response::Files(entries) = result {
                files.set(Some(Files { layers, entries, merged: true }));
            }
        });
    };
    let descriptors = move |items: Vec<Descriptor>, layers: bool| {
        view! {
            <div class="reg-list">
                {items.into_iter().map(|item| {
                    let digest = item.digest.clone();
                    let artifact = !image_layer(&item);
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
                        {value.layers.iter().all(image_layer).then(|| {
                            let size = value.layers.iter().map(|l| l.size as f64).sum::<f64>();
                            view! {
                                <div class="reg-line">
                                    <button class="btn sm" disabled=busy on:click=filesystem>"Browse image filesystem"</button>
                                    <span class="muted">{format!("Downloads all layers ({}) without importing the image.",fmt::bytes_si(size))}</span>
                                </div>
                            }
                        })}
                        <span class="muted">"Browse files downloads only that layer and shows its changes. Per layer: 128 MiB compressed, 512 MiB expanded."</span>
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
            {move || files.get().map(|Files { layers, entries, merged }| {
                let search = RwSignal::new(String::new());
                let limit = RwSignal::new(150);
                let title = if merged { "Image filesystem".to_owned() } else { format!("Layer files · {}",layers[0]) };
                view! {
                    <h4 class="reg-digest">{title}</h4>
                    <div class="reg-line">
                        <input class="input" placeholder="Filter by path" aria-label="Filter layer files" on:input=move |ev| { search.set(event_target_value(&ev)); limit.set(150); }/>
                        <span class="muted">"Preview text up to 64 KiB by downloading the layer again."</span>
                    </div>
                    <div class="reg-list">
                        {move || {
                            let query = search.get();
                            let filtered:Vec<_> = entries.iter().filter(|f| f.path.contains(&query)).collect();
                            let count = filtered.len();
                            view! {
                                <span class="muted">{format!("{count} matching entries")}</span>
                                {filtered.into_iter().take(limit.get()).map(|f| {
                                    let path = f.path.clone();
                                    let digest = layers[f.layer].clone();
                                    view! {
                                        <div class="reg-line">
                                            <span class="mono">{f.path.clone()}</span>
                                            <span class="muted">{format!("{} · {}", f.kind,fmt::bytes_si(f.size as f64))}</span>
                                            {f.readable.then(||view!{<button class="btn sm" disabled=busy on:click=move |_| browse(digest.clone(),Some(path.clone()))>"Preview"</button>})}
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
