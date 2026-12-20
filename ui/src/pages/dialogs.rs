//! Dialog that browses the files of a volume or an image (merged view or single layers).

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::pages::files::FileBrowser;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

#[component]
pub fn FilesDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        store.files.get().map(|subject| {
            let title = match &subject {
                FilesSubject::Volume(name) => format!("Volume · {name}"),
                FilesSubject::Image { name, .. } => format!("Image · {name}"),
            };
            let body = match subject {
                FilesSubject::Volume(name) => view! { <VolumeFiles name=name/> }.into_any(),
                FilesSubject::Image { id, .. } => view! { <ImageFiles id=id/> }.into_any(),
            };
            view! {
                <div class="modal-wrap" on:click=move |_| store.files.set(None)>
                    <div class="modal wide tall" on:click=|ev| ev.stop_propagation()>
                        <div class="modal-head">
                            <h3>{title}</h3>
                            <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| store.files.set(None)><Icon name="x" size=18/></button>
                        </div>
                        <div class="modal-body">{body}</div>
                    </div>
                </div>
            }
        })
    }
}

#[component]
fn VolumeFiles(name: String) -> impl IntoView {
    view! {
        <div class="fb-banner"><Icon name="info" size=15/>"Changes are written straight into the volume. A hidden helper container gives access and is removed when you close this window."</div>
        <FileBrowser base=FsTarget::Volume { name }/>
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageTab {
    Files,
    Layers,
}

/// Dockerfile steps are noisy: drop the shell wrapper the builder adds.
fn clean_step(text: &str) -> String {
    let t = text.trim();
    let t = t.strip_prefix("/bin/sh -c #(nop) ").unwrap_or(t);
    let t = t.strip_prefix("/bin/sh -c ").map(|rest| format!("RUN {rest}")).unwrap_or_else(|| t.to_string());
    let t = t.replace("&&", "&&\n    ");
    if t.is_empty() { "(no command recorded)".to_string() } else { t }
}

fn short_step(text: &str) -> String {
    let one_line = clean_step(text).replace("\n    ", " ");
    if one_line.chars().count() > 64 {
        format!("{}…", one_line.chars().take(64).collect::<String>())
    } else {
        one_line
    }
}

#[component]
fn ImageFiles(id: String) -> impl IntoView {
    let layers: RwSignal<Option<Result<ImageLayers, String>>> = RwSignal::new(None);
    let tab = RwSignal::new(ImageTab::Files);
    let layer: RwSignal<Option<u32>> = RwSignal::new(None);

    {
        let id = id.clone();
        leptos::task::spawn_local(async move {
            layers.set(Some(api::image_layers(&id).await));
        });
    }

    let base = FsTarget::Image { id, layer: None };
    move || match layers.get() {
        None => view! {
            <div class="fb-banner"><Icon name="info" size=15/>"Reading the image layers…"</div>
            {skeleton_rows(6)}
            <p class="faint" style="padding:0 20px">"The image is exported once and cached while this app runs. Large images can take a little while."</p>
        }
        .into_any(),
        Some(Err(e)) => empty_state("alert", "Cannot read this image", e).into_any(),
        Some(Ok(info)) => {
            let fs_layers: Vec<ImageLayer> = info.layers.iter().filter(|l| l.index.is_some()).cloned().collect();
            let options = fs_layers
                .iter()
                .map(|l| {
                    let index = l.index.unwrap_or(0);
                    view! { <option value=index.to_string()>{format!("Layer {} · {} · {}", index + 1, fmt::bytes_si(l.size as f64), short_step(&l.created_by))}</option> }
                })
                .collect_view();
            let steps = info.layers.clone();
            let fs_count = fs_layers.len();
            let base = base.clone();
            view! {
                <div class="fb-banner">
                    <Icon name="layers" size=15/>
                    {format!("{} · {} · {} filesystem layers · read-only", info.platform, fmt::bytes_si(info.total_size as f64), fs_count)}
                </div>
                <div class="fb-subtabs">
                    <div class="seg">
                        <button class=move || if tab.get() == ImageTab::Files { "on" } else { "" } on:click=move |_| tab.set(ImageTab::Files)><Icon name="folder" size=14/>"Files"</button>
                        <button class=move || if tab.get() == ImageTab::Layers { "on" } else { "" } on:click=move |_| tab.set(ImageTab::Layers)><Icon name="layers" size=14/>"Layers"</button>
                    </div>
                    {move || (tab.get() == ImageTab::Files).then(|| view! {
                        <label class="faint" style="font-size:12px">"View"</label>
                        <select
                            class="input"
                            style="height:30px;max-width:60%"
                            on:change=move |ev| layer.set(event_target_value(&ev).parse::<u32>().ok())
                            prop:value=move || layer.get().map(|l| l.to_string()).unwrap_or_default()
                        >
                            <option value="">"Merged filesystem (what a container sees)"</option>
                            {options.clone()}
                        </select>
                        {move || layer.get().is_some().then(|| view! { <span class="faint" style="font-size:12px">"Changes added by this layer are marked."</span> })}
                    })}
                </div>
                <div class="fb-tabbody">
                    <div style=move || if tab.get() == ImageTab::Files { "display:contents" } else { "display:none" }>
                        <FileBrowser base=base.clone() layer=layer/>
                    </div>
                    {move || (tab.get() == ImageTab::Layers).then(|| {
                        let steps = steps.clone();
                        view! {
                            <div class="layer-list">
                                {steps.into_iter().enumerate().map(|(n, step)| {
                                    let index = step.index;
                                    view! {
                                        <div class="layer-row">
                                            <div class="layer-no">{match index { Some(i) => view! { <span class="chip tone-violet">{format!("L{}", i + 1)}</span> }.into_any(), None => view! { <span class="chip tone-slate">"meta"</span> }.into_any() }}</div>
                                            <div class="layer-main">
                                                <pre class="layer-cmd">{clean_step(&step.created_by)}</pre>
                                                <div class="faint" style="font-size:12px">
                                                    {format!("step {}", n + 1)}
                                                    {(!step.created.is_empty()).then(|| format!(" · {}", fmt::ago_iso(&step.created)))}
                                                    {index.map(|_| format!(" · {} in {} files", fmt::bytes_si(step.size as f64), step.files))}
                                                </div>
                                            </div>
                                            {index.map(|i| view! {
                                                <button class="btn sm" on:click=move |_| {
                                                    layer.set(Some(i));
                                                    tab.set(ImageTab::Files);
                                                }><Icon name="folder" size=14/>"Browse"</button>
                                            })}
                                        </div>
                                    }
                                }).collect_view()}
                            </div>
                        }
                    })}
                </div>
            }
            .into_any()
        }
    }
}
