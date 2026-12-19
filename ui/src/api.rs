//! Bridge to the Tauri backend. Outside Tauri (plain browser) it falls back to the built-in
//! demo backend, which is handy for design work and screenshots.

use cd_models::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "core"], js_name = invoke, catch)]
    async fn tauri_invoke(cmd: &str, args: JsValue) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "event"], js_name = listen, catch)]
    async fn tauri_listen(event: &str, handler: &Closure<dyn FnMut(JsValue)>) -> Result<JsValue, JsValue>;
}

pub fn is_tauri() -> bool {
    web_sys::window()
        .map(|w| js_sys::Reflect::has(&w, &JsValue::from_str("__TAURI__")).unwrap_or(false))
        .unwrap_or(false)
}

fn js_error(e: JsValue) -> String {
    e.as_string()
        .or_else(|| js_sys::JSON::stringify(&e).ok().and_then(|s| s.as_string()))
        .unwrap_or_else(|| "unknown error".to_string())
}

#[derive(Serialize)]
pub struct NoArgs {}

pub async fn call<A: Serialize, T: DeserializeOwned>(cmd: &str, args: &A) -> Result<T, String> {
    let args_json = serde_json::to_string(args).map_err(|e| e.to_string())?;
    let result_json = if is_tauri() {
        let js_args = js_sys::JSON::parse(&args_json).map_err(|_| "invalid arguments".to_string())?;
        let value = tauri_invoke(cmd, js_args).await.map_err(js_error)?;
        js_sys::JSON::stringify(&value)
            .ok()
            .and_then(|s| s.as_string())
            .unwrap_or_else(|| "null".to_string())
    } else {
        crate::demo::handle(cmd, &args_json)?
    };
    serde_json::from_str(&result_json).map_err(|e| format!("{cmd}: unexpected response ({e})"))
}

/// Subscribes to a backend event for the lifetime of the app.
pub fn listen<T: DeserializeOwned + 'static>(event: &'static str, mut handler: impl FnMut(T) + 'static) {
    if !is_tauri() {
        crate::demo::listen(event, handler);
        return;
    }
    let callback = Closure::<dyn FnMut(JsValue)>::new(move |ev: JsValue| {
        let payload = js_sys::Reflect::get(&ev, &JsValue::from_str("payload")).unwrap_or(JsValue::NULL);
        if let Some(json) = js_sys::JSON::stringify(&payload).ok().and_then(|s| s.as_string()) {
            if let Ok(value) = serde_json::from_str::<T>(&json) {
                handler(value);
            }
        }
    });
    leptos::task::spawn_local(async move {
        let _ = tauri_listen(event, &callback).await;
        callback.forget();
    });
}

// ----- typed commands -----

/// Copies text via the async clipboard API (web-sys gates it behind an unstable flag, so go through JS).
pub fn copy_text(text: &str) {
    use wasm_bindgen::JsCast;
    let Some(window) = web_sys::window() else { return };
    let clipboard = js_sys::Reflect::get(&window.navigator(), &JsValue::from_str("clipboard")).unwrap_or(JsValue::UNDEFINED);
    if clipboard.is_undefined() {
        return;
    }
    if let Ok(func) = js_sys::Reflect::get(&clipboard, &JsValue::from_str("writeText")).and_then(|f| f.dyn_into::<js_sys::Function>()) {
        let _ = func.call1(&clipboard, &JsValue::from_str(text));
    }
}

#[derive(Serialize)]
struct Id<'a> {
    id: &'a str,
}

pub async fn engine_status() -> Result<EngineStatus, String> {
    call("engine_status", &NoArgs {}).await
}
pub async fn engine_info() -> Result<EngineInfo, String> {
    call("engine_info", &NoArgs {}).await
}
pub async fn list_contexts() -> Result<Vec<ContextInfo>, String> {
    call("list_contexts", &NoArgs {}).await
}
pub async fn select_context(name: &str) -> Result<(), String> {
    #[derive(Serialize)]
    struct A<'a> {
        name: &'a str,
    }
    call("select_context", &A { name }).await
}
pub async fn list_containers() -> Result<Vec<ContainerSummary>, String> {
    call("list_containers", &NoArgs {}).await
}
pub async fn inspect_container(id: &str) -> Result<ContainerDetail, String> {
    call("inspect_container", &Id { id }).await
}
pub async fn container_action(id: &str, action: ContainerAction) -> Result<(), String> {
    #[derive(Serialize)]
    struct A<'a> {
        id: &'a str,
        action: ContainerAction,
    }
    call("container_action", &A { id, action }).await
}
pub async fn list_images() -> Result<Vec<ImageSummary>, String> {
    call("list_images", &NoArgs {}).await
}
pub async fn remove_image(id: &str, force: bool) -> Result<(), String> {
    #[derive(Serialize)]
    struct A<'a> {
        id: &'a str,
        force: bool,
    }
    call("remove_image", &A { id, force }).await
}
pub async fn prune_images(all_unused: bool) -> Result<PruneResult, String> {
    #[derive(Serialize)]
    struct A {
        all_unused: bool,
    }
    call("prune_images", &A { all_unused }).await
}
pub async fn list_networks() -> Result<Vec<NetworkSummary>, String> {
    call("list_networks", &NoArgs {}).await
}
pub async fn remove_network(id: &str) -> Result<(), String> {
    call("remove_network", &Id { id }).await
}
pub async fn disk_usage() -> Result<DiskUsage, String> {
    call("disk_usage", &NoArgs {}).await
}
pub async fn remove_volume(name: &str) -> Result<(), String> {
    #[derive(Serialize)]
    struct A<'a> {
        name: &'a str,
    }
    call("remove_volume", &A { name }).await
}
pub async fn prune_volumes(all: bool) -> Result<PruneResult, String> {
    #[derive(Serialize)]
    struct A {
        all: bool,
    }
    call("prune_volumes", &A { all }).await
}
pub async fn prune_build_cache(all: bool) -> Result<PruneResult, String> {
    #[derive(Serialize)]
    struct A {
        all: bool,
    }
    call("prune_build_cache", &A { all }).await
}
pub async fn list_builders() -> Result<BuildersReport, String> {
    call("list_builders", &NoArgs {}).await
}
pub async fn start_logs(id: &str, tail: Option<u32>, timestamps: bool) -> Result<String, String> {
    #[derive(Serialize)]
    struct A<'a> {
        id: &'a str,
        tail: Option<u32>,
        timestamps: bool,
    }
    call("start_logs", &A { id, tail, timestamps }).await
}
pub async fn stop_logs(stream_id: &str) -> Result<(), String> {
    #[derive(Serialize)]
    struct A<'a> {
        stream_id: &'a str,
    }
    call("stop_logs", &A { stream_id }).await
}
pub async fn open_url(url: &str) -> Result<(), String> {
    #[derive(Serialize)]
    struct A<'a> {
        url: &'a str,
    }
    call("open_url", &A { url }).await
}
