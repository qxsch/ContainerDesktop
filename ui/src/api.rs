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
        crate::demo::handle_async(cmd, &args_json).await?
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
pub async fn selected_context() -> Result<String, String> {
    call("selected_context", &NoArgs {}).await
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
pub async fn container_connections(id: &str) -> Result<ContainerConnections, String> {
    call("container_connections", &Id { id }).await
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
pub async fn prune_images(all_unused: bool) -> Result<ImagePrune, String> {
    #[derive(Serialize)]
    struct A {
        all_unused: bool,
    }
    call("prune_images", &A { all_unused }).await
}

// ----- local image operations -----

/// Starts pulling an image in the background; follow it with the `IMAGE_JOB` event.
pub async fn image_pull(reference: &str) -> Result<ImageJob, String> {
    call("image_pull", &serde_json::json!({ "reference": reference })).await
}
/// Asks for a file in a native dialog, then saves the images into it in the background. `None` when the dialog was cancelled.
pub async fn image_save(images: &[String]) -> Result<Option<ImageJob>, String> {
    call("image_save", &serde_json::json!({ "images": images })).await
}
/// Asks for an archive in a native dialog, then loads it in the background. `None` when the dialog was cancelled.
pub async fn image_load() -> Result<Option<ImageJob>, String> {
    call("image_load", &NoArgs {}).await
}
pub async fn image_jobs() -> Result<Vec<ImageJob>, String> {
    call("image_jobs", &NoArgs {}).await
}
pub async fn image_job_cancel(id: &str) -> Result<(), String> {
    call("image_job_cancel", &Id { id }).await
}
pub async fn image_job_dismiss(id: &str) -> Result<bool, String> {
    call("image_job_dismiss", &Id { id }).await
}
/// Adds `target` as a tag of the image; `remove_old` names one of its tags to take off again (a rename).
pub async fn image_retag(id: &str, target: &str, remove_old: Option<&str>) -> Result<Retagged, String> {
    call("image_retag", &serde_json::json!({ "id": id, "target": target, "remove_old": remove_old })).await
}
pub async fn image_pins() -> Result<Vec<ImagePin>, String> {
    call("image_pins", &NoArgs {}).await
}
pub async fn image_pin(id: &str, pinned: bool) -> Result<Vec<ImagePin>, String> {
    call("image_pin", &serde_json::json!({ "id": id, "pinned": pinned })).await
}
/// Compares local tags (all, or those of `ids`) with what their registries have now.
pub async fn image_updates_check(ids: Option<&[String]>) -> Result<Vec<ImageUpdate>, String> {
    call("image_updates_check", &serde_json::json!({ "ids": ids })).await
}
/// The last comparison, without asking the registries.
pub async fn image_updates() -> Result<Vec<ImageUpdate>, String> {
    call("image_updates", &NoArgs {}).await
}
/// Verifies the Cosign signatures of `digest`, or of the digest the local image was pulled as.
pub async fn image_verify(reference: &str, digest: Option<&str>) -> Result<SignatureCheck, String> {
    call("image_verify", &serde_json::json!({ "reference": reference, "digest": digest })).await
}
pub async fn image_signatures() -> Result<Vec<SignatureCheck>, String> {
    call("image_signatures", &NoArgs {}).await
}
pub async fn image_signers() -> Result<Vec<TrustedSigner>, String> {
    call("image_signers", &NoArgs {}).await
}
pub async fn image_signers_save(signers: &[TrustedSigner]) -> Result<Vec<TrustedSigner>, String> {
    call("image_signers_save", &serde_json::json!({ "signers": signers })).await
}
pub async fn image_rollbacks() -> Result<Vec<RollbackPoint>, String> {
    call("image_rollbacks", &NoArgs {}).await
}
/// Points the tag at the image it had before the last pull, or back again.
pub async fn image_rollback(reference: &str) -> Result<RollbackPoint, String> {
    call("image_rollback", &serde_json::json!({ "reference": reference })).await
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
pub async fn start_merged_logs(targets: &[LogTarget], tail: Option<u32>, timestamps: bool) -> Result<String, String> {
    call("start_merged_logs", &serde_json::json!({ "targets": targets, "tail": tail, "timestamps": timestamps })).await
}
pub async fn open_url(url: &str) -> Result<(), String> {
    #[derive(Serialize)]
    struct A<'a> {
        url: &'a str,
    }
    call("open_url", &A { url }).await
}

// ----- file browser -----

pub async fn inspect_image(id: &str) -> Result<ImageDetail, String> {
    call("inspect_image", &Id { id }).await
}
pub async fn image_efficiency(id: &str) -> Result<(ImageLayers, u64), String> {
    call("image_efficiency", &Id { id }).await
}
pub async fn image_compare(id: &str, other: &str) -> Result<ImageComparison, String> {
    call("image_compare", &serde_json::json!({ "id": id, "other": other })).await
}
pub async fn image_path_history(id: &str, path: &str) -> Result<Vec<PathRevision>, String> {
    call("image_path_history", &serde_json::json!({ "id": id, "path": path })).await
}
pub async fn image_text_pair(id: &str, other: &str, path: &str, left_layer: Option<u32>, right_layer: Option<u32>) -> Result<(Option<String>, Option<String>), String> {
    call("image_text_pair", &serde_json::json!({ "id": id, "other": other, "path": path, "left_layer": left_layer, "right_layer": right_layer })).await
}
pub async fn image_analysis_tool(id: &str, other: Option<&str>, tool: &str) -> Result<String, String> {
    call("image_analysis_tool", &serde_json::json!({ "id": id, "other": other, "tool": tool })).await
}
pub async fn fs_list(target: &FsTarget, path: &str) -> Result<FsListing, String> {
    call("fs_list", &serde_json::json!({ "target": target, "path": path })).await
}
pub async fn fs_read(target: &FsTarget, path: &str) -> Result<FsFile, String> {
    call("fs_read", &serde_json::json!({ "target": target, "path": path })).await
}
pub async fn fs_write(target: &FsTarget, path: &str, text: &str) -> Result<(), String> {
    call("fs_write", &serde_json::json!({ "target": target, "path": path, "text": text })).await
}
pub async fn fs_upload(target: &FsTarget, dir: &str, name: &str, base64: &str) -> Result<(), String> {
    call("fs_upload", &serde_json::json!({ "target": target, "dir": dir, "name": name, "base64": base64 })).await
}
pub async fn fs_mkdir(target: &FsTarget, path: &str) -> Result<(), String> {
    call("fs_mkdir", &serde_json::json!({ "target": target, "path": path })).await
}
pub async fn fs_delete(target: &FsTarget, path: &str) -> Result<(), String> {
    call("fs_delete", &serde_json::json!({ "target": target, "path": path })).await
}
pub async fn fs_rename(target: &FsTarget, from: &str, to: &str) -> Result<(), String> {
    call("fs_rename", &serde_json::json!({ "target": target, "from": from, "to": to })).await
}
pub async fn fs_download(target: &FsTarget, path: &str) -> Result<String, String> {
    call("fs_download", &serde_json::json!({ "target": target, "path": path })).await
}
pub async fn fs_close(target: &FsTarget, endpoint: &str) -> Result<(), String> {
    call("fs_close", &serde_json::json!({ "target": target, "endpoint": endpoint })).await
}
pub async fn reveal_path(path: &str) -> Result<(), String> {
    call("reveal_path", &serde_json::json!({ "path": path })).await
}

// ----- terminal -----

pub async fn exec_start(id: &str, sandbox_id: Option<String>, cols: u32, rows: u32) -> Result<String, String> {
    call("exec_start", &serde_json::json!({ "id": id, "sandbox_id":sandbox_id, "cols": cols, "rows": rows })).await
}
pub async fn exec_write(session: &str, data: &str) -> Result<(), String> {
    call("exec_write", &serde_json::json!({ "session": session, "data": data })).await
}
pub async fn exec_resize(session: &str, cols: u32, rows: u32) -> Result<(), String> {
    call("exec_resize", &serde_json::json!({ "session": session, "cols": cols, "rows": rows })).await
}
pub async fn exec_stop(session: &str) -> Result<(), String> {
    call("exec_stop", &serde_json::json!({ "session": session })).await
}

// ----- creating containers and volumes -----

pub async fn list_volumes() -> Result<Vec<VolumeSummary>, String> {
    call("list_volumes", &NoArgs {}).await
}
pub async fn create_volume(request: &VolumeCreate) -> Result<String, String> {
    call("create_volume", &serde_json::json!({ "request": request })).await
}
// ----- volume recovery and backups; the starting commands return a job id, the progress arrives on `events::VOLUME_JOB` -----

pub async fn volume_users(volume: &str) -> Result<Vec<VolumeUser>, String> {
    call("volume_users", &serde_json::json!({ "volume": volume })).await
}
pub async fn volume_jobs() -> Result<Vec<VolumeJob>, String> {
    call("volume_jobs", &NoArgs {}).await
}
pub async fn volume_job_cancel(id: &str) -> Result<(), String> {
    call("volume_job_cancel", &Id { id }).await
}
pub async fn volume_job_dismiss(id: &str) -> Result<(), String> {
    call("volume_job_dismiss", &Id { id }).await
}
pub async fn volume_clone(request: &CloneRequest) -> Result<String, String> {
    call("volume_clone", &serde_json::json!({ "request": request })).await
}
pub async fn volume_savepoint_create(request: &SavePointRequest) -> Result<String, String> {
    call("volume_savepoint_create", &serde_json::json!({ "request": request })).await
}
pub async fn volume_savepoints() -> Result<Vec<SavePoint>, String> {
    call("volume_savepoints", &NoArgs {}).await
}
pub async fn volume_savepoint_delete(id: &str) -> Result<(), String> {
    call("volume_savepoint_delete", &Id { id }).await
}
/// Restores a save point, a backup or a file into a volume. Also imports files.
pub async fn volume_restore(request: &RestoreRequest) -> Result<String, String> {
    call("volume_restore", &serde_json::json!({ "request": request })).await
}
pub async fn volume_export(request: &ExportRequest) -> Result<String, String> {
    call("volume_export", &serde_json::json!({ "request": request })).await
}
pub async fn volume_backup_create(request: &BackupRequest) -> Result<String, String> {
    call("volume_backup_create", &serde_json::json!({ "request": request })).await
}
pub async fn volume_backups() -> Result<Vec<BackupRecord>, String> {
    call("volume_backups", &NoArgs {}).await
}
pub async fn volume_backup_delete(id: &str) -> Result<(), String> {
    call("volume_backup_delete", &Id { id }).await
}
pub async fn volume_backup_dir() -> Result<String, String> {
    call("volume_backup_dir", &NoArgs {}).await
}
pub async fn volume_policy_get(volume: &str) -> Result<PolicyView, String> {
    call("volume_policy_get", &serde_json::json!({ "volume": volume })).await
}
pub async fn volume_policy_set(policy: &VolumePolicy) -> Result<PolicyView, String> {
    call("volume_policy_set", &serde_json::json!({ "policy": policy })).await
}
pub async fn volume_policy_run(volume: &str, plan: PlanKind) -> Result<String, String> {
    call("volume_policy_run", &serde_json::json!({ "volume": volume, "plan": plan })).await
}
pub async fn volume_keypair() -> Result<KeyPair, String> {
    call("volume_keypair", &NoArgs {}).await
}

/// Pulls the image first when the engine does not have it; `events::PULL` tells how far that is.
pub async fn create_container(request: &ContainerCreate, request_id: u32) -> Result<ContainerCreated, String> {
    call("create_container", &serde_json::json!({ "request": request, "request_id": request_id })).await
}
pub async fn container_template(id: &str) -> Result<ContainerTemplate, String> {
    call("container_template", &Id { id }).await
}
pub async fn edit_container(request: &ContainerEdit, request_id: u32) -> Result<ContainerCreated, String> {
    call("edit_container", &serde_json::json!({ "request": request, "request_id": request_id })).await
}
pub async fn commit_container(id: &str, reference: &str) -> Result<String, String> {
    call("commit_container", &serde_json::json!({ "id": id, "reference": reference })).await
}
pub async fn export_container(id: &str) -> Result<String, String> {
    call("export_container", &Id { id }).await
}

// ----- networks -----

pub async fn create_network(request: &NetworkCreate) -> Result<String, String> {
    call("create_network", &serde_json::json!({ "request": request })).await
}
pub async fn inspect_network(id: &str) -> Result<NetworkDetail, String> {
    call("inspect_network", &Id { id }).await
}
pub async fn connect_network(network: &str, container: &str, aliases: &[String], ipv4: &str) -> Result<(), String> {
    call("connect_network", &serde_json::json!({ "network": network, "container": container, "aliases": aliases, "ipv4": ipv4 })).await
}
pub async fn disconnect_network(network: &str, container: &str, force: bool) -> Result<(), String> {
    call("disconnect_network", &serde_json::json!({ "network": network, "container": container, "force": force })).await
}
pub async fn prune_networks() -> Result<PruneResult, String> {
    call("prune_networks", &NoArgs {}).await
}
pub async fn network_topology() -> Result<ResourceGraph, String> {
    call("network_topology", &NoArgs {}).await
}
pub async fn network_diagnose(source_id: &str, destination: &str, port: u16, probe_http: bool) -> Result<NetworkDiagnostic, String> {
    call("network_diagnose", &serde_json::json!({
        "source_id": source_id, "destination": destination, "port": port, "probe_http": probe_http
    })).await
}

// ----- managed identities -----

pub async fn identities_status() -> Result<IdentitiesStatus, String> {
    call("identities_status", &NoArgs {}).await
}
pub async fn identity_applications(context: &str, search: &str) -> Result<Vec<AzApplication>, String> {
    call("identity_applications", &serde_json::json!({ "context": context, "search": search })).await
}
pub async fn identity_create(request: &NewIdentity) -> Result<Identity, String> {
    call("identity_create", &serde_json::json!({ "request": request })).await
}
pub async fn identity_delete(id: &str, delete_app: bool) -> Result<(), String> {
    call("identity_delete", &serde_json::json!({ "id": id, "delete_app": delete_app })).await
}
pub async fn identity_renew(id: &str) -> Result<(), String> {
    call("identity_renew", &serde_json::json!({ "id": id })).await
}
pub async fn identity_assign(container: &str, identity: Option<&str>) -> Result<(), String> {
    call("identity_assign", &serde_json::json!({ "container": container, "identity": identity })).await
}

// ----- Azure site-to-site -----

pub async fn az_contexts() -> Result<AzContexts, String> {
    call("az_contexts", &NoArgs {}).await
}
pub async fn az_open_shell(install: bool) -> Result<(), String> {
    call("az_open_shell", &serde_json::json!({ "install": install })).await
}
pub async fn az_subscriptions(context: &str) -> Result<Vec<AzSubscription>, String> {
    call("az_subscriptions", &serde_json::json!({ "context": context })).await
}
pub async fn az_hubs(context: &str, subscription_id: &str) -> Result<Vec<AzHub>, String> {
    call("az_hubs", &serde_json::json!({ "context": context, "subscription_id": subscription_id })).await
}
pub async fn az_relays(context: &str, subscription_id: &str) -> Result<Vec<AzHub>, String> {
    call("az_relays", &serde_json::json!({ "context": context, "subscription_id": subscription_id })).await
}
pub async fn s2s_public_ip() -> Result<S2sPublicIp, String> {
    call("s2s_public_ip", &NoArgs {}).await
}
pub async fn s2s_status() -> Result<S2sStatus, String> {
    call("s2s_status", &NoArgs {}).await
}
pub async fn s2s_connect(request: &S2sRequest) -> Result<(), String> {
    call("s2s_connect", &serde_json::json!({ "request": request })).await
}
pub async fn s2s_update(update: &S2sUpdate) -> Result<(), String> {
    call("s2s_update", &serde_json::json!({ "update": update })).await
}
pub async fn s2s_restart(network: &str) -> Result<(), String> {
    call("s2s_restart", &serde_json::json!({ "network": network })).await
}
pub async fn s2s_disconnect(network: &str, update_azure: bool) -> Result<(), String> {
    call("s2s_disconnect", &serde_json::json!({ "network": network, "update_azure": update_azure })).await
}

// ----- Kubernetes -----

pub async fn kube_status() -> Result<KubeStatus, String> {
    call("kube_status", &NoArgs {}).await
}
pub async fn kube_enable(version: &str) -> Result<(), String> {
    call("kube_enable", &serde_json::json!({ "version": version })).await
}
pub async fn kube_releases(refresh: bool) -> Result<KubeReleases, String> {
    call("kube_releases", &serde_json::json!({ "refresh": refresh })).await
}
pub async fn window_theme(theme: &WindowTheme) -> Result<(), String> {
    call("window_theme", &serde_json::json!({ "theme": theme })).await
}
pub async fn kube_upgrade(version: &str) -> Result<(), String> {
    call("kube_upgrade", &serde_json::json!({ "version": version })).await
}
pub async fn kube_start() -> Result<(), String> {
    call("kube_start", &NoArgs {}).await
}
pub async fn kube_stop() -> Result<(), String> {
    call("kube_stop", &NoArgs {}).await
}
pub async fn kube_disable(remove_images: bool) -> Result<(), String> {
    call("kube_disable", &serde_json::json!({ "remove_images": remove_images })).await
}
pub async fn kube_overview() -> Result<KubeOverview, String> {
    call("kube_overview", &NoArgs {}).await
}
pub async fn kube_graph() -> Result<ResourceGraph, String> {
    call("kube_graph", &NoArgs {}).await
}
pub async fn helm_tool_status() -> Result<HelmToolStatus, String> {
    call("helm_tool_status", &NoArgs {}).await
}
pub async fn helm_list(namespace: Option<&str>) -> Result<Vec<HelmRelease>, String> {
    call("helm_list", &serde_json::json!({ "namespace": namespace })).await
}
pub async fn helm_history(name: &str, namespace: &str) -> Result<Vec<HelmReleaseRevision>, String> {
    call("helm_history", &serde_json::json!({ "name": name, "namespace": namespace })).await
}
pub async fn kube_delete(kind: &str, namespace: &str, name: &str) -> Result<(), String> {
    call("kube_delete", &serde_json::json!({ "kind": kind, "namespace": namespace, "name": name })).await
}
pub async fn kube_restart(namespace: &str, name: &str) -> Result<(), String> {
    call("kube_restart", &serde_json::json!({ "namespace": namespace, "name": name })).await
}
pub async fn kube_scale(namespace: &str, name: &str, replicas: u32) -> Result<(), String> {
    call("kube_scale", &serde_json::json!({ "namespace": namespace, "name": name, "replicas": replicas })).await
}
pub async fn kube_pod_logs(namespace: &str, pod: &str, tail: u32) -> Result<String, String> {
    call("kube_pod_logs", &serde_json::json!({ "namespace": namespace, "pod": pod, "tail": tail })).await
}
pub async fn kube_apply(target: Option<&KubeObject>, yaml: &str, preview: bool) -> Result<String, String> {
    call("kube_apply", &serde_json::json!({ "target": target, "yaml": yaml, "preview": preview })).await
}
pub async fn kube_discover() -> Result<Vec<KubeResource>, String> {
    call("kube_discover", &NoArgs {}).await
}
pub async fn kube_browse(resource: &str, namespace: &str) -> Result<Vec<KubeRow>, String> {
    call("kube_browse", &serde_json::json!({ "resource": resource, "namespace": namespace })).await
}
pub async fn kube_inspect(target: &KubeObject, view: KubeView) -> Result<String, String> {
    call("kube_inspect", &serde_json::json!({ "target": target, "view": view })).await
}
pub async fn kube_metrics() -> Result<Vec<KubeUsage>, String> {
    call("kube_metrics", &NoArgs {}).await
}
pub async fn kube_terminal(target: &PodShell, cols: u32, rows: u32) -> Result<String, String> {
    call("kube_terminal", &serde_json::json!({ "target": target, "cols": cols, "rows": rows })).await
}
pub async fn kube_forward_start(request: &KubeForward) -> Result<(), String> {
    call("kube_forward_start", &serde_json::json!({ "request": request })).await
}
pub async fn kube_forward_list() -> Result<Vec<ForwardStatus>, String> {
    call("kube_forward_list", &NoArgs {}).await
}
pub async fn kube_forward_stop(local: u16) -> Result<(), String> {
    call("kube_forward_stop", &serde_json::json!({ "local": local })).await
}
pub async fn helm_repos() -> Result<Vec<HelmRepo>, String> {
    call("helm_repos", &NoArgs {}).await
}
pub async fn helm_search(query: &str) -> Result<Vec<HelmChart>, String> {
    call("helm_search", &serde_json::json!({ "query": query })).await
}
pub async fn helm_repo_change(change: &HelmRepoChange) -> Result<(), String> {
    call("helm_repo_change", &serde_json::json!({ "change": change })).await
}
pub async fn helm_change(name: &str, namespace: &str, change: &HelmChange) -> Result<(), String> {
    call("helm_change", &serde_json::json!({ "name": name, "namespace": namespace, "change": change })).await
}
pub async fn kube_load_image(image: &str) -> Result<String, String> {
    call("kube_load_image", &serde_json::json!({ "image": image })).await
}
pub async fn kube_kubeconfig(merge: bool, make_current: bool) -> Result<(), String> {
    call("kube_kubeconfig", &serde_json::json!({ "merge": merge, "make_current": make_current })).await
}

// ----- Rancher Desktop, WSL resources, preferences -----

pub async fn rd_status() -> Result<RdStatus, String> {
    call("rd_status", &NoArgs {}).await
}
pub async fn rd_start() -> Result<(), String> {
    call("rd_start", &NoArgs {}).await
}
pub async fn rd_stop() -> Result<(), String> {
    call("rd_stop", &NoArgs {}).await
}
/// Full edition: the built-in engine's proxies and CA certificates; `save` writes them first.
pub async fn engine_network(save: Option<&engine_network::EngineNetwork>) -> Result<engine_network::EngineNetwork, String> {
    call("engine_network", &serde_json::json!({ "save": save })).await
}
/// Describes PEM certificates without saving them.
pub async fn engine_certificates_parse(pem: &str) -> Result<Vec<engine_network::CaCertificate>, String> {
    call("engine_certificates_parse", &serde_json::json!({ "pem": pem })).await
}
/// Full edition: installs WSL (Windows asks for permission).
pub async fn wsl_install() -> Result<(), String> {
    call("wsl_install", &NoArgs {}).await
}
/// Full edition: deletes the backend's WSL distribution with everything in it.
pub async fn backend_reset(everything: bool) -> Result<(), String> {
    call("backend_reset", &serde_json::json!({ "everything": everything })).await
}
/// Full edition: raises the data disk's limit to `gib` GiB (a running engine restarts).
pub async fn backend_grow_data_disk(gib: u64) -> Result<(), String> {
    call("backend_grow_data_disk", &serde_json::json!({ "gib": gib })).await
}
pub async fn wsl_resources() -> Result<WslResources, String> {
    call("wsl_resources", &NoArgs {}).await
}
pub async fn wsl_save(settings: &WslSettings) -> Result<(), String> {
    call("wsl_save", &serde_json::json!({ "settings": settings })).await
}
pub async fn wsl_apply(settings: &WslSettings) -> Result<(), String> {
    call("wsl_apply", &serde_json::json!({ "settings": settings })).await
}
pub async fn get_prefs() -> Result<AppPrefs, String> {
    call("get_prefs", &NoArgs {}).await
}
pub async fn set_prefs(prefs: &AppPrefs) -> Result<(), String> {
    call("set_prefs", &serde_json::json!({ "prefs": prefs })).await
}
pub async fn get_launch_at_login() -> Result<bool, String> {
    call("get_launch_at_login", &NoArgs {}).await
}
pub async fn set_launch_at_login(enabled: bool) -> Result<bool, String> {
    call("set_launch_at_login", &serde_json::json!({ "enabled": enabled })).await
}

// ----- diagnostics and image insights -----

pub async fn local_tool_status(name: &str) -> Result<LocalToolStatus, String> {
    call("local_tool_status", &serde_json::json!({ "name": name })).await
}
pub async fn tool_install(name: &str) -> Result<LocalToolStatus, String> {
    call("tool_install", &serde_json::json!({ "name": name })).await
}
pub async fn tool_remove(name: &str) -> Result<LocalToolStatus, String> {
    call("tool_remove", &serde_json::json!({ "name": name })).await
}
pub async fn image_sbom_generate(image_id: &str) -> Result<ImageSbom, String> {
    call("image_sbom_generate", &serde_json::json!({ "image_id": image_id })).await
}
pub async fn image_sbom_export(document: &str, name: &str) -> Result<String, String> {
    call("image_sbom_export", &serde_json::json!({ "document": document, "name": name })).await
}
pub async fn image_scan(scanner: &str, image_id: &str) -> Result<VulnerabilityReport, String> {
    call("image_scan", &serde_json::json!({ "scanner": scanner, "image_id": image_id })).await
}
pub async fn image_reports(image_id: &str) -> Result<ImageReports, String> {
    call("image_reports", &serde_json::json!({ "image_id": image_id })).await
}
pub async fn image_security() -> Result<Vec<ImageSecurity>, String> {
    call("image_security", &NoArgs {}).await
}
pub async fn image_security_overview() -> Result<SecurityOverview, String> {
    call("image_security_overview", &NoArgs {}).await
}
pub async fn diagnostics_overview() -> Result<DiagnosticsOverview, String> {
    call("diagnostics_overview", &NoArgs {}).await
}
pub async fn diagnostics_export(options: &SupportBundleOptions) -> Result<SupportBundleResult, String> {
    call("diagnostics_export", &serde_json::json!({ "options": options })).await
}
pub async fn telemetry_status() -> Result<TelemetryStatus, String> {
    call("telemetry_status", &NoArgs {}).await
}
pub async fn telemetry_configure(config: &TelemetryConfig) -> Result<TelemetryStatus, String> {
    call("telemetry_configure", &serde_json::json!({ "config": config })).await
}
pub async fn telemetry_test(config: &TelemetryConfig) -> Result<(), String> {
    call("telemetry_test", &serde_json::json!({ "config": config })).await
}

// ----- updates -----

pub async fn update_status() -> Result<UpdateStatus, String> {
    call("update_status", &NoArgs {}).await
}
pub async fn update_check() -> Result<UpdateStatus, String> {
    call("update_check", &NoArgs {}).await
}
pub async fn update_set_automatic(enabled: bool) -> Result<(), String> {
    call("update_set_automatic", &serde_json::json!({ "enabled": enabled })).await
}
pub async fn update_install() -> Result<(), String> {
    call("update_install", &NoArgs {}).await
}
pub async fn update_cancel() -> Result<(), String> {
    call("update_cancel", &NoArgs {}).await
}

// ---------- Compose and builds ----------

pub async fn operation_cancel(op_id: &str) -> Result<(), String> {
    call("operation_cancel", &serde_json::json!({ "op_id": op_id })).await
}
pub async fn compose_projects() -> Result<Vec<ComposeProject>, String> {
    call("compose_projects", &NoArgs {}).await
}
pub async fn compose_files(project: &str) -> Result<Vec<ComposeFile>, String> {
    call("compose_files", &serde_json::json!({ "project": project })).await
}
pub async fn compose_action(project: &str, action: &str, services: &[String], replicas: Option<u32>) -> Result<String, String> {
    call("compose_action", &serde_json::json!({ "project": project, "action": action, "services": services, "replicas": replicas })).await
}
pub async fn compose_forget(project: &str) -> Result<(), String> {
    call("compose_forget", &serde_json::json!({ "project": project })).await
}
pub async fn compose_preview(spec: &ComposeDeploy) -> Result<ComposePreview, String> {
    call("compose_preview", &serde_json::json!({ "spec": spec })).await
}
pub async fn compose_deploy(spec: &ComposeDeploy) -> Result<String, String> {
    call("compose_deploy", &serde_json::json!({ "spec": spec })).await
}
pub async fn dockerfile_info(spec: &BuildSpec) -> Result<DockerfileInfo, String> {
    call("dockerfile_info", &serde_json::json!({ "spec": spec })).await
}
pub async fn build_start(spec: &BuildSpec) -> Result<String, String> {
    call("build_start", &serde_json::json!({ "spec": spec })).await
}
pub async fn build_history() -> Result<Vec<BuildRecord>, String> {
    call("build_history", &NoArgs {}).await
}
pub async fn build_history_remove(id: Option<&str>) -> Result<(), String> {
    call("build_history_remove", &serde_json::json!({ "id": id })).await
}
/// The system's open dialog; `filters` pairs a label with patterns such as `*.yaml;*.yml`.
pub async fn pick_path(folder: bool, title: &str, start: Option<&str>, filters: &[(&str, &str)]) -> Result<Option<String>, String> {
    let filters: Vec<KeyValue> = filters.iter().map(|(k, v)| KeyValue { key: k.to_string(), value: v.to_string() }).collect();
    call("pick_path", &serde_json::json!({ "folder": folder, "title": title, "start": start, "filters": filters })).await
}