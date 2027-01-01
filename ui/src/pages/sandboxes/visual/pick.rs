//! The picker of a credential: what is chosen so far on a button, and a list to choose from. The list says what the
//! host knows of each credential, and whether it allows what the rule sends.
use super::*;
use crate::credentials::{self as host, Pick};
use cdsbx_spec::credential::check_name;
use cdsbx_spec::scope::Scope;
use leptos::html;
use wasm_bindgen::JsCast;

/// The state of a credential as a badge, or that nothing defines it.
fn state_badge(pick: &Pick) -> impl IntoView {
    match &pick.state {
        Some((state, source)) => {
            let note = pick.note.as_deref().filter(|_| host::needs_attention(state)).map(host::plain);
            view! {<span class=host::state_class(state) title=note>{host::state_label(state, source)}</span>}.into_any()
        }
        None => view! {<span class="badge warn" title="Nothing defines it on this computer yet">"Not defined"</span>}.into_any(),
    }
}

/// Whether the credential allows the requests that the rule sends, when that is known.
fn fit_mark(fits: Option<bool>) -> impl IntoView {
    fits.map(|allows| {
        if allows {
            view! {<span class="vpick-fit ok"><Icon name="check" size=12/>"Allows these requests"</span>}.into_any()
        } else {
            view! {<span class="vpick-fit no"><Icon name="alert" size=12/>"Does not allow these requests"</span>}.into_any()
        }
    })
}

/// Moves the focus to the option after the one that a key was pressed on, or before it; above the first one it goes
/// back to the search field.
fn step(ev: &web_sys::KeyboardEvent, down: bool, find: NodeRef<html::Input>) {
    let Some(button) = ev.current_target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()) else { return };
    let item = button.closest("li").ok().flatten();
    let next = item.and_then(|li| if down { li.next_element_sibling() } else { li.previous_element_sibling() });
    match next.and_then(|li| li.query_selector("button").ok().flatten()).and_then(|b| b.dyn_into::<web_sys::HtmlElement>().ok()) {
        Some(next) => {
            let _ = next.focus();
        }
        None if !down => {
            if let Some(input) = find.get_untracked() {
                let _ = input.focus();
            }
        }
        None => {}
    }
}

/// The credential of a call or of an inspected rule. `value` is the name chosen now, empty for none, `wants` what the
/// rule sends with it, and `choose` takes the name that was picked, empty for none.
pub(super) fn credential_picker(
    ed: Ed,
    value: Memo<String>,
    wants: Memo<Vec<Scope>>,
    tip: &'static str,
    none: &'static str,
    choose: impl Fn(String) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    let store = expect_context::<Store>();
    let open = RwSignal::new(false);
    let query = RwSignal::new(String::new());
    let shell = NodeRef::<html::Div>::new();
    let toggle = NodeRef::<html::Button>::new();
    let find = NodeRef::<html::Input>::new();
    let list = NodeRef::<html::Ul>::new();
    let picks = Memo::new(move |_| {
        let here = ed.recipe.with(host::used_by);
        let wants = wants.get();
        store.credential_names.with(|offered| store.credentials.with(|known| host::picks(offered, known.as_ref(), &here, &wants)))
    });
    let shown = Memo::new(move |_| {
        let q = query.get();
        picks.with(|all| all.iter().filter(|p| p.matches(&q)).cloned().collect::<Vec<_>>())
    });
    // A profile can name a credential that another computer defines, so a name that nothing here defines can be used.
    let typed = Memo::new(move |_| {
        let q = query.get().trim().to_owned();
        (check_name(&q).is_ok() && picks.with(|all| all.iter().all(|p| p.name != q))).then_some(q)
    });
    let current = Memo::new(move |_| {
        let name = value.get();
        picks.with(|all| all.iter().find(|p| p.name == name).cloned())
    });
    Effect::new(move |_| {
        if open.get() {
            if let Some(input) = find.get() {
                let _ = input.focus();
            }
        }
    });
    let close = move |refocus: bool| {
        open.set(false);
        query.set(String::new());
        if refocus {
            if let Some(button) = toggle.get_untracked() {
                let _ = button.focus();
            }
        }
    };
    let pick = move |name: String| {
        choose(name);
        close(true);
    };
    let option = move |p: Pick| {
        let name = p.name.clone();
        let chosen = p.name.clone();
        let picked = p.name.clone();
        let nofit = p.fits == Some(false);
        let says = p.says();
        let allows = p.allows();
        let title = p.note.clone().map(|n| host::plain(&n));
        let badge = state_badge(&p);
        let mark = fit_mark(p.fits);
        view! {
            <li role="none">
                <button type="button" role="option" class="vpick-opt" class:on=move || value.get() == chosen class:nofit=nofit
                    aria-selected=move || (value.get() == name).to_string() title=title
                    on:click=move |_| pick(picked.clone())
                    on:keydown=move |ev| match ev.key().as_str() {
                        "ArrowDown" => { ev.prevent_default(); step(&ev, true, find) }
                        "ArrowUp" => { ev.prevent_default(); step(&ev, false, find) }
                        _ => {}
                    }>
                    <span class="vpick-line"><span class="vpick-name mono">{p.name.clone()}</span>{badge}{mark}</span>
                    {(!says.is_empty()).then(|| view! {<span class="vpick-sub">{says.clone()}</span>})}
                    {(!allows.is_empty()).then(|| view! {<span class="vpick-scopes">{allows.clone()}</span>})}
                </button>
            </li>
        }
    };
    view! {
        <div class="field vpick" title=tip node_ref=shell
            on:focusout=move |ev| {
                let inside = ev.related_target().and_then(|t| t.dyn_into::<web_sys::Node>().ok())
                    .zip(shell.get_untracked()).is_some_and(|(node, shell)| shell.contains(Some(&node)));
                if !inside {
                    open.set(false);
                    query.set(String::new());
                }
            }
            on:keydown=move |ev| if ev.key() == "Escape" && open.get_untracked() {
                ev.stop_propagation();
                close(true);
            }>
            <span class="field-label">"Credential"</span>
            <button type="button" class="input vpick-btn" node_ref=toggle aria-haspopup="listbox" aria-label="Credential"
                aria-expanded=move || open.get().to_string()
                on:mousedown=|ev| ev.prevent_default()
                on:click=move |_| if open.get_untracked() { close(false) } else { open.set(true) }>
                {move || match current.get() {
                    Some(p) => view! {<span class="vpick-name mono">{p.name.clone()}</span>{state_badge(&p)}}.into_any(),
                    None => match value.get() {
                        name if name.is_empty() => view! {<span class="vpick-none">{none}</span>}.into_any(),
                        name => view! {<span class="vpick-name mono">{name}</span>}.into_any(),
                    },
                }}
                <Icon name="chevron-down" size=14/>
            </button>
            {move || open.get().then(|| view! {
                <div class="vpick-panel"
                    on:mousedown=|ev| {
                        let in_field = ev.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()).is_some();
                        if !in_field { ev.prevent_default() }
                    }>
                    <input class="input plain vpick-find" node_ref=find spellcheck="false" autocomplete="off"
                        placeholder="Find a credential, or type a name" aria-label="Find a credential"
                        prop:value=move || query.get()
                        on:input=move |ev| query.set(event_target_value(&ev))
                        on:keydown=move |ev| match ev.key().as_str() {
                            "Enter" => {
                                ev.prevent_default();
                                let first = shown.with_untracked(|s| s.first().map(|p| p.name.clone()));
                                let named = query.with_untracked(|q| !q.trim().is_empty());
                                if let Some(name) = first.filter(|_| named).or_else(|| typed.get_untracked()) {
                                    pick(name);
                                }
                            }
                            "ArrowDown" => {
                                ev.prevent_default();
                                let first = list.get_untracked()
                                    .and_then(|l| l.query_selector("button").ok().flatten())
                                    .and_then(|b| b.dyn_into::<web_sys::HtmlElement>().ok());
                                if let Some(first) = first {
                                    let _ = first.focus();
                                }
                            }
                            _ => {}
                        }/>
                    <ul class="vpick-list" role="listbox" aria-label="Credentials" node_ref=list>
                        <li role="none">
                            <button type="button" role="option" class="vpick-opt" class:on=move || value.with(String::is_empty)
                                aria-selected=move || value.with(String::is_empty).to_string()
                                on:click=move |_| pick(String::new())
                                on:keydown=move |ev| match ev.key().as_str() {
                                    "ArrowDown" => { ev.prevent_default(); step(&ev, true, find) }
                                    "ArrowUp" => { ev.prevent_default(); step(&ev, false, find) }
                                    _ => {}
                                }>
                                <span class="vpick-line"><span class="vpick-none">{none}</span></span>
                            </button>
                        </li>
                        {move || shown.get().into_iter().map(option).collect_view()}
                        {move || typed.get().map(|name| {
                            let used = name.clone();
                            view! {
                                <li role="none">
                                    <button type="button" role="option" class="vpick-opt" aria-selected="false"
                                        on:click=move |_| pick(used.clone())
                                        on:keydown=move |ev| match ev.key().as_str() {
                                            "ArrowDown" => { ev.prevent_default(); step(&ev, true, find) }
                                            "ArrowUp" => { ev.prevent_default(); step(&ev, false, find) }
                                            _ => {}
                                        }>
                                        <span class="vpick-line"><span class="vpick-name mono">{name.clone()}</span>
                                            <span class="badge warn">"Not defined"</span></span>
                                        <span class="vpick-sub">"Use this name anyway; define it under Sandboxes > Credentials"</span>
                                    </button>
                                </li>
                            }
                        })}
                    </ul>
                    {move || (shown.with(Vec::is_empty) && typed.with(Option::is_none)).then(|| view! {
                        <p class="field-hint">"No credential matches. Define one under Sandboxes > Credentials."</p>
                    })}
                </div>
            })}
        </div>
    }
}
