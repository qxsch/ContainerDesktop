use super::{inspect::Inspector, *};
use crate::pages::images::image_label;

fn transfer(store: Store, panel: Panel, request: Request) {
    let host = panel.host.get_value();
    panel.busy.set(true);
    panel.error.set(String::new());
    store.run(async move {
        let result = call(host, request).await;
        panel.busy.try_set(false);
        match result? {
            Response::Message(message) => Ok(message),
            _ => Err("Unexpected transfer response".into()),
        }
    });
}

#[component]
fn Push(panel: Panel, image: ImageSummary) -> impl IntoView {
    let workspace = expect_context::<Workspace>();
    let store = expect_context::<Store>();
    let label = image_label(&image);
    let source = image.repo_tags.first().map(|s| cd_models::split_image(s));
    let repo = RwSignal::new(String::new());
    let tag = RwSignal::new(source.map(|(_, tag)| tag).unwrap_or_else(|| "latest".into()));
    let push = move |_| {
        let repository = repo.get_untracked().trim().to_owned();
        let tag = tag.get_untracked().trim().to_owned();
        let id = image.id.clone();
        let destination = format!("{}/{repository}:{tag}", panel.host.get_value());
        store.confirm(
            format!("Publish {}?", image_label(&image)),
            format!("Push to {destination}. This adds a local tag and can replace an existing remote tag. Anyone with access to the repository can download the image."),
            "Push image", true, move || {
                if !panel.busy.is_disposed() {
                    transfer(store, panel, Request::Push { id:id.clone(), repository:repository.clone(), tag:tag.clone() });
                }
            });
    };
    view! {
        <div class="card">
            <div class="reg-line"><h3>"Push local image"</h3><span class="mono">{label}</span>
                <button class="btn ghost sm" on:click=move |_| workspace.push.set(None)>"Cancel"</button>
            </div>
            <div class="reg-line">
                <strong>{format!("{}/",panel.host.get_value())}</strong>
                <input class="input" aria-label="Destination repository" placeholder="team/image" prop:value=move || repo.get() on:input=move |ev| repo.set(event_target_value(&ev))/>
                <input class="input" aria-label="Destination tag" placeholder="Tag" prop:value=move || tag.get() on:input=move |ev| tag.set(event_target_value(&ev))/>
                <button class="btn primary" disabled=move || !valid_repository(repo.get().trim()) || !valid_tag(tag.get().trim()) || !store.connected() || panel.busy.get() on:click=push>
                    <Icon name="upload" size=15/>"Push…"
                </button>
            </div>
        </div>
    }
}

#[component]
pub(super) fn Browser(host: String) -> impl IntoView {
    let workspace = expect_context::<Workspace>();
    let store = expect_context::<Store>();
    let namespace = preset(&host).map(|(_, n)| n).unwrap_or_default();
    let scoped = !namespace.is_empty();
    let ns = RwSignal::new(namespace.to_owned());
    let panel = Panel::new(host);
    let busy = move || panel.busy.get();
    let catalog = RwSignal::new(None::<Listing>);
    let limit = RwSignal::new(500);
    let search = RwSignal::new(String::new());
    let repo = RwSignal::new(String::new());
    let tags = RwSignal::new(None::<Listing>);
    let tag = RwSignal::new("latest".to_owned());
    let inspect = RwSignal::new(None::<(String, String)>);
    let repositories = move |cursor: String| {
        let namespace = ns.get_untracked().trim().to_owned();
        if cursor.is_empty() {
            catalog.set(None);
            limit.set(500);
        }
        panel.send(Request::Repositories { namespace, cursor }, move |reply| {
            if let Response::Repositories(list) = reply {
                catalog.update(|current| {
                    let current = current.get_or_insert_with(Listing::default);
                    current.items.extend(list.items);
                    current.next = list.next;
                    current.note = list.note;
                });
            }
        });
    };
    let list_tags = move |repository: String, after: String| {
        repo.set(repository.clone());
        if after.is_empty() {
            tags.set(None);
            inspect.set(None);
            tag.set("latest".into());
        }
        panel.send(Request::Tags { repository, after }, move |reply| {
            if let Response::Tags(list) = reply {
                tags.update(|current| {
                    let current = current.get_or_insert_with(Listing::default);
                    current.items.extend(list.items);
                    current.next = list.next;
                });
            }
        });
    };
    let open = move |reference: String| {
        tag.set(reference.clone());
        inspect.set(Some((repo.get_untracked().trim().into(), reference)));
    };
    let ops = expect_context::<crate::pages::image_ops::ImageOps>();
    let pull = move |value: String| {
        let separator = if valid_digest(&value) { '@' } else { ':' };
        let reference = format!("{}/{}{separator}{value}", panel.host.get_value(), repo.get_untracked().trim());
        ops.start_pull(store, reference);
    };
    let can_pull = move || store.connected() && !busy();
    view! {
        {move || workspace.push.get().map(|image| view! { <Push panel=panel image=image/> })}
        {panel.notice()}
        <div class="reg-browser">
            <div class="card">
                <div class="reg-line">
                    <h3>"Repositories"</h3>
                    <button class="btn sm" disabled=busy on:click=move |_| repositories(String::new())>"Browse"</button>
                </div>
                <div class="reg-line">
                    {scoped.then(|| view! {
                        <input class="input" aria-label="Organization or namespace" placeholder="Namespace" disabled=busy prop:value=move || ns.get() on:input=move |ev| {
                            ns.set(event_target_value(&ev));
                            catalog.set(None);
                        }/>
                    })}
                    <input class="input" aria-label="Filter repositories" placeholder="Filter repositories" on:input=move |ev| search.set(event_target_value(&ev).to_lowercase())/>
                </div>
                {move || match catalog.get() {
                    None => view! { <p class="muted">"Browse the catalog or enter a repository directly if listing is restricted."</p> }.into_any(),
                    Some(list) => {
                        let query = search.get();
                        let filtered: Vec<_> = list.items.into_iter().filter(|s| s.contains(&query)).collect();
                        let count = filtered.len();
                        view! {
                            <p class="muted">{list.note}</p>
                            <div class="reg-list">
                                {filtered.into_iter().take(limit.get()).map(|name| {
                                    let display = name.clone();
                                    view! { <button class="btn ghost" disabled=busy on:click=move |_| list_tags(name.clone(),String::new())><Icon name="layers" size=15/>{display}</button> }
                                }).collect_view()}
                            </div>
                            <div class="reg-line">
                                <span class="muted">{format!("{} of {count} matching",count.min(limit.get()))}</span>
                                {(count>limit.get()).then(||view!{<button class="btn sm" on:click=move |_| limit.update(|v| *v+=500)>"Show more"</button>})}
                                {list.next.map(|cursor|view!{<button class="btn sm" disabled=busy on:click=move |_| repositories(cursor.clone())>"Load next page"</button>})}
                            </div>
                        }.into_any()
                    }
                }}
            </div>
            <div class="card">
                <div class="reg-line"><h3>"Tags"</h3><span class="muted">{panel.host.get_value()}</span></div>
                <div class="reg-line">
                    <input class="input mono" aria-label="Repository" placeholder="Repository, e.g. library/nginx" disabled=busy prop:value=move || repo.get() on:input=move |ev| {
                        repo.set(event_target_value(&ev));
                        tags.set(None);
                        inspect.set(None);
                    }/>
                    <button class="btn" disabled=move || busy() || !valid_repository(repo.get().trim()) on:click=move |_| list_tags(repo.get_untracked().trim().into(),String::new())>"List tags"</button>
                </div>
                <div class="reg-line">
                    <input class="input mono" aria-label="Tag or digest" placeholder="Tag or sha256 digest" prop:value=move || tag.get() on:input=move |ev| tag.set(event_target_value(&ev))/>
                    <button class="btn primary" disabled=move || busy() || !valid_repository(repo.get().trim()) || tag.get().trim().is_empty() on:click=move |_| open(tag.get_untracked().trim().into())>"Inspect"</button>
                    <button class="btn" disabled=move || !can_pull() || !valid_repository(repo.get().trim()) || !tag.with(|v| valid_tag(v.trim()) || valid_digest(v.trim())) on:click=move |_| pull(tag.get_untracked().trim().into())><Icon name="download" size=15/>"Pull"</button>
                </div>
                <Show when=move || !store.connected()><p class="muted">"Connect an engine to pull or push. Remote inspection is still available."</p></Show>
                {move || tags.get().map(|list| {
                    view! {
                        <div class="reg-list">
                            {list.items.is_empty().then(||view!{<span class="muted">"No tags returned."</span>})}
                            {list.items.into_iter().map(|name| {
                                let reference = name.clone();
                                let display = name.clone();
                                view! {
                                    <div class="reg-line">
                                        <button class="btn ghost mono" disabled=busy on:click=move |_| open(reference.clone())>{display}</button>
                                        <button class="btn sm" disabled=move || !can_pull() on:click=move |_| pull(name.clone())>"Pull"</button>
                                    </div>
                                }
                            }).collect_view()}
                            {list.next.map(|cursor|view! {
                                <button class="btn sm" disabled=busy on:click=move |_| list_tags(repo.get_untracked(),cursor.clone())>"More tags"</button>
                            })}
                        </div>
                    }
                })}
            </div>
        </div>
        {move || inspect.get().map(|(repository,reference)|view!{<Inspector host=panel.host.get_value() repository=repository reference=reference/>})}
    }
}
