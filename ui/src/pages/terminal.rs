//! Interactive terminal in a container, rendered by xterm.js.

use crate::api;
use crate::components::*;
use crate::data;
use base64::Engine as _;
use cd_models::*;
use leptos::prelude::*;
use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = cdTerm, js_name = available)]
    fn term_available() -> bool;
    #[wasm_bindgen(js_namespace = cdTerm, js_name = create)]
    fn term_create(el: &web_sys::Element, on_data: &Closure<dyn FnMut(String)>, on_resize: &Closure<dyn FnMut(u32, u32)>) -> u32;
    #[wasm_bindgen(js_namespace = cdTerm, js_name = size)]
    fn term_size(id: u32) -> js_sys::Array;
    #[wasm_bindgen(js_namespace = cdTerm, js_name = write)]
    fn term_write(id: u32, b64: &str);
    #[wasm_bindgen(js_namespace = cdTerm, js_name = writeText)]
    fn term_write_text(id: u32, text: &str);
    #[wasm_bindgen(js_namespace = cdTerm, js_name = focus)]
    fn term_focus(id: u32);
    #[wasm_bindgen(js_namespace = cdTerm, js_name = clear)]
    fn term_clear(id: u32);
    #[wasm_bindgen(js_namespace = cdTerm, js_name = dispose)]
    fn term_dispose(id: u32);
}

#[derive(Clone, PartialEq)]
enum Conn {
    Connecting,
    Live,
    Ended { missing_shell: bool },
    Failed(String),
}

#[derive(Default)]
struct TermState {
    handle: Option<u32>,
    session: Option<String>,
    keep_alive: Vec<Box<dyn Any>>,
    generation: u32,
}

type State = StoredValue<TermState, LocalStorage>;

fn teardown(state: State) {
    let (handle, session) = state
        .try_update_value(|s| {
            s.generation += 1;
            (s.handle.take(), s.session.take())
        })
        .unwrap_or((None, None));
    if let Some(session) = session {
        data::unsubscribe_exec(&session);
        leptos::task::spawn_local(async move {
            let _ = api::exec_stop(&session).await;
        });
    }
    if let Some(handle) = handle {
        term_dispose(handle);
    }
    state.try_update_value(|s| s.keep_alive.clear());
}

#[derive(Clone)]
pub enum TerminalTarget {
    Container(String),
    Agent { name: String, id: String },
    Pod(PodShell),
    Debug { id: String, image: String, pull: data::PullSignal },
}

async fn connect(state: State, generation: u32, target: TerminalTarget, el: web_sys::Element, conn: RwSignal<Conn>) {
    if state.try_with_value(|s| s.generation) != Some(generation) {
        return;
    }
    if !term_available() {
        conn.set(Conn::Failed("The terminal component could not be loaded.".to_string()));
        return;
    }

    let session_cell: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let on_data = {
        let cell = session_cell.clone();
        Closure::<dyn FnMut(String)>::new(move |data: String| {
            let session = cell.borrow().clone();
            if let Some(session) = session {
                leptos::task::spawn_local(async move {
                    let _ = api::exec_write(&session, &data).await;
                });
            }
        })
    };
    let on_resize = {
        let cell = session_cell.clone();
        Closure::<dyn FnMut(u32, u32)>::new(move |cols: u32, rows: u32| {
            let session = cell.borrow().clone();
            if let Some(session) = session {
                leptos::task::spawn_local(async move {
                    let _ = api::exec_resize(&session, cols, rows).await;
                });
            }
        })
    };
    let handle = term_create(&el, &on_data, &on_resize);
    let size = term_size(handle);
    let cols = size.get(0).as_f64().unwrap_or(80.0) as u32;
    let rows = size.get(1).as_f64().unwrap_or(24.0) as u32;
    // Closing the tab must release the terminal even while a helper is downloading.
    state.update_value(|s| {
        s.handle = Some(handle);
        s.keep_alive = vec![Box::new(on_data), Box::new(on_resize)];
    });

    let ordinary_shell = matches!(target, TerminalTarget::Container(_));
    let result = match target {
        TerminalTarget::Container(id) => api::exec_start(&id, None, cols, rows).await,
        TerminalTarget::Agent { name, id } => api::exec_start(&name, Some(id), cols, rows).await,
        TerminalTarget::Pod(pod) => api::kube_terminal(&pod, cols, rows).await,
        TerminalTarget::Debug { id, image, pull } => super::debug_shell::start(&id, &image, cols, rows, pull).await,
    };
    let stale = state.try_with_value(|s| s.generation != generation).unwrap_or(true);
    match result {
        Ok(session) if stale => {
            data::unsubscribe_exec(&session);
            let _ = api::exec_stop(&session).await;
        }
        Ok(session) => {
            *session_cell.borrow_mut() = Some(session.clone());
            conn.set(Conn::Live);
            let prefix = RefCell::new(Vec::new());
            data::subscribe_exec(
                &session,
                Rc::new(move |out: ExecOutput| {
                    if !out.data.is_empty() {
                        term_write(handle, &out.data);
                        // A failed OCI exec can span multiple output chunks.
                        let mut prefix = prefix.borrow_mut();
                        if ordinary_shell && prefix.len() < 2048 {
                            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&out.data) {
                                let remaining = 2048 - prefix.len();
                                prefix.extend(bytes.into_iter().take(remaining));
                            }
                        }
                    }
                    if out.ended {
                        let code = out.exit_code;
                        term_write_text(handle, &format!("\r\n\x1b[2m[session ended{}]\x1b[0m\r\n", code.map(|c| format!(" · exit code {c}")).unwrap_or_default()));
                        let missing_shell = super::debug_shell::session_lacks_shell(code, &String::from_utf8_lossy(&prefix.take()));
                        conn.set(Conn::Ended { missing_shell });
                    }
                }),
            );
            state.update_value(|s| s.session = Some(session));
            term_focus(handle);
        }
        Err(e) => {
            if !stale {
                teardown(state);
                conn.set(Conn::Failed(e));
            }
        }
    }
}

#[component]
pub fn TerminalView(
    target: TerminalTarget,
    #[prop(into)] running: Signal<bool>,
    #[prop(optional, into)]
    on_debug: Option<Callback<()>>,
) -> impl IntoView {
    let agent = matches!(target, TerminalTarget::Agent { .. });
    let hint = match &target {
        TerminalTarget::Container(_) => "bash if available, otherwise sh",
        TerminalTarget::Agent { .. } => "Profile command · Close to end this session",
        TerminalTarget::Pod(_) => "kubectl exec · /bin/sh",
        TerminalTarget::Debug { .. } => "Helper shell · closing removes the helper",
    };
    let host = NodeRef::<leptos::html::Div>::new();
    let state: State = StoredValue::new_local(TermState::default());
    let conn = RwSignal::new(Conn::Connecting);
    let attempt = RwSignal::new(0u32);

    Effect::new(move |_| {
        attempt.track();
        if !running.get() {
            teardown(state);
            return;
        }
        let Some(el) = host.get() else { return };
        teardown(state);
        conn.set(Conn::Connecting);
        let el: web_sys::Element = el.unchecked_into();
        let target = target.clone();
        let generation = state.with_value(|s| s.generation);
        // wait one frame so the host has its final size before xterm measures it
        request_animation_frame(move || {
            leptos::task::spawn_local(connect(state, generation, target, el, conn));
        });
    });

    on_cleanup(move || teardown(state));

    let status = move || match conn.get() {
        Conn::Connecting => view! { <span class="badge info">"Connecting…"</span> }.into_any(),
        Conn::Live => view! { <span class="badge ok">"Connected"</span> }.into_any(),
        Conn::Ended { .. } => view! { <span class="badge warn">"Session ended"</span> }.into_any(),
        Conn::Failed(_) => view! { <span class="badge bad">"Failed"</span> }.into_any(),
    };
    let failure = move || match conn.get() {
        Conn::Failed(e) => Some((super::debug_shell::is_missing_shell(&e), e)),
        Conn::Ended { missing_shell: true } => Some((true, String::new())),
        _ => None,
    };

    view! {
        <div class="log-toolbar">
            {status}
            <span class="faint" style="font-size:12px">{hint}</span>
            <span style="flex:1"></span>
            <button class="btn sm" on:click=move |_| {
                if let Some(handle) = state.with_value(|s| s.handle) {
                    term_clear(handle);
                }
            }><Icon name="trash" size=14/>"Clear"</button>
            <button class="btn sm" disabled=move || matches!(conn.get(), Conn::Connecting) || (agent && matches!(conn.get(), Conn::Live)) on:click=move |_| attempt.update(|a| *a += 1)><Icon name="refresh" size=14/>"New session"</button>
        </div>
        {move || failure().map(|(missing_shell, e)| {
            let offer = on_debug.filter(|_| missing_shell);
            view! {
                <div class="term-error">
                    {e}
                    {offer.map(|open| view! {
                        <div class="term-hint">
                            "This container has no shell. A temporary debug helper can access its processes and files. "
                            <button class="btn sm" on:click=move |_| open.run(())><Icon name="terminal" size=14/>"Open a debug shell"</button>
                        </div>
                    })}
                </div>
            }
        })}
        {move || (!running.get()).then(|| empty_state("terminal", "Container is not running", "Start the container to open a terminal."))}
        <div class="term-host" class:hidden=move || !running.get() node_ref=host></div>
    }
}
