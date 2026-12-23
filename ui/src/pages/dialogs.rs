//! Dialog that browses the files of a volume. Images have their own drawer (`image_drawer`).

use crate::components::*;
use crate::pages::files::FileBrowser;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

#[component]
pub fn FilesDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        store.files.get().map(|subject| {
            let FilesSubject::Volume(name) = subject;
            let title = format!("Volume · {name}");
            view! {
                <div class="modal-wrap" on:click=move |_| store.files.set(None)>
                    <div class="modal wide tall" on:click=|ev| ev.stop_propagation()>
                        <div class="modal-head">
                            <h3>{title}</h3>
                            <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| store.files.set(None)><Icon name="x" size=18/></button>
                        </div>
                        <div class="modal-body"><VolumeFiles name=name/></div>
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