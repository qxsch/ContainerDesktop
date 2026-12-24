//! Long-running CLI operations: Compose project actions and deployments, and image builds. Their output streams to
//! the UI on `events::OPERATION` while they run, and they can be cancelled.

use crate::AppState;
use cd_engine::{compose, contexts};
use cd_models::{
    events, remember_projects, BuildRecord, BuildSpec, ComposeDeploy, ComposeFile, ComposePreview, ComposeProject,
    DockerfileInfo, KeyValue, OperationOutput, OperationResult,
};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter as _, Manager as _, State};
use tokio::io::{AsyncBufReadExt as _, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, Notify};

const KEEP_LINES: usize = 20_000;
const HISTORY_LINES: usize = 2_000;
const HISTORY_LEN: usize = 50;

static NEXT_OP: AtomicU64 = AtomicU64::new(1);
static CANCELS: LazyLock<Mutex<HashMap<String, Arc<Notify>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static HISTORY: Mutex<()> = Mutex::new(());
static KNOWN: Mutex<()> = Mutex::new(());

type OnDone = Box<dyn FnOnce(&AppHandle, &OperationResult, &[String]) + Send>;

fn context(state: &AppState) -> String {
    let context = state.manager.status().context;
    if context.is_empty() { contexts::DEFAULT_CONTEXT.to_string() } else { context }
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

fn read_lines(stream: impl AsyncRead + Unpin + Send + 'static, tx: mpsc::UnboundedSender<String>) {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stream);
        let mut buf = Vec::new();
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).trim_end_matches(['\r', '\n']).to_string();
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }
        }
    });
}

/// docker.exe starts its plugins (compose, buildx) as child processes, so cancelling ends the whole tree.
async fn kill_tree(pid: Option<u32>) {
    let Some(pid) = pid else { return };
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"]).creation_flags(0x0800_0000);
        let _ = tokio::time::timeout(Duration::from_secs(10), cmd.output()).await;
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).output().await;
    }
}

/// The line that explains a failure: the last one that mentions an error, or else the last one.
fn failure_text(lines: &[String]) -> String {
    let meaningful = |l: &&String| !l.trim().is_empty() && l.trim() != "------";
    lines
        .iter()
        .rev()
        .filter(meaningful)
        .find(|l| l.to_ascii_lowercase().contains("error"))
        .or_else(|| lines.iter().rev().find(meaningful))
        .map(|l| l.trim().chars().take(600).collect())
        .unwrap_or_else(|| "The command failed.".to_string())
}

/// Starts the command and streams its output; returns the id its `OperationOutput` events carry.
fn run(app: AppHandle, op_id: String, mut cmd: Command, on_done: Option<OnDone>) -> Result<String, String> {
    use std::process::Stdio;
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound { "The Docker CLI was not found.".to_string() } else { e.to_string() }
    })?;
    let pid = child.id();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    if let Some(out) = child.stdout.take() {
        read_lines(out, tx.clone());
    }
    if let Some(err) = child.stderr.take() {
        read_lines(err, tx);
    }
    let cancel = Arc::new(Notify::new());
    CANCELS.lock().unwrap().insert(op_id.clone(), cancel.clone());
    let id = op_id.clone();
    tokio::spawn(async move {
        let started = Instant::now();
        let mut waiter = tokio::spawn(async move { child.wait().await });
        let mut tick = tokio::time::interval(Duration::from_millis(120));
        let (mut pending, mut kept) = (Vec::<String>::new(), Vec::<String>::new());
        let (mut open, mut cancelled) = (true, false);
        let mut exit: Option<bool> = None;
        let mut drain_until: Option<Instant> = None;
        loop {
            tokio::select! {
                line = rx.recv(), if open => match line {
                    Some(line) => {
                        if kept.len() == KEEP_LINES {
                            kept.drain(..KEEP_LINES / 10);
                        }
                        kept.push(line.clone());
                        pending.push(line);
                    }
                    None => open = false,
                },
                _ = tick.tick() => {
                    if !pending.is_empty() {
                        let _ = app.emit(events::OPERATION, OperationOutput { op_id: id.clone(), lines: std::mem::take(&mut pending), done: None });
                    }
                    // A grandchild can keep the pipes open after the command itself ended.
                    if drain_until.is_some_and(|d| Instant::now() > d) {
                        break;
                    }
                }
                _ = cancel.notified(), if !cancelled => {
                    cancelled = true;
                    kill_tree(pid).await;
                    drain_until.get_or_insert(Instant::now() + Duration::from_secs(5));
                }
                status = &mut waiter, if exit.is_none() => {
                    exit = Some(matches!(status, Ok(Ok(s)) if s.success()));
                    drain_until.get_or_insert(Instant::now() + Duration::from_secs(3));
                }
            }
            if !open && exit.is_some() {
                break;
            }
        }
        if exit.is_none() {
            exit = Some(matches!(tokio::time::timeout(Duration::from_secs(5), waiter).await, Ok(Ok(Ok(s))) if s.success()));
        }
        CANCELS.lock().unwrap().remove(&id);
        let success = exit == Some(true) && !cancelled;
        let result = OperationResult {
            success,
            cancelled,
            error: if success || cancelled { String::new() } else { failure_text(&kept) },
            duration_ms: started.elapsed().as_millis() as u64,
        };
        if let Some(on_done) = on_done {
            on_done(&app, &result, &kept);
        }
        let _ = app.emit(events::OPERATION, OperationOutput { op_id: id, lines: pending, done: Some(result) });
        let _ = app.emit(events::CHANGED, ());
    });
    Ok(op_id)
}

fn new_op(prefix: &str) -> String {
    format!("{prefix}-{}-{}", now_secs(), NEXT_OP.fetch_add(1, Ordering::Relaxed))
}

#[tauri::command(rename_all = "snake_case")]
pub fn operation_cancel(op_id: String) {
    if let Some(cancel) = CANCELS.lock().unwrap().get(&op_id) {
        cancel.notify_one();
    }
}

// ---------- Compose ----------

/// Projects seen with their compose files on this machine, per engine context, so an application that is down stays
/// listed and can be brought up again.
type Known = BTreeMap<String, Vec<ComposeProject>>;

fn known_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(compose_root(app)?.join("known.json"))
}

fn load_known(app: &AppHandle) -> Known {
    known_path(app).ok().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_known(app: &AppHandle, known: &Known) -> Result<(), String> {
    let path = known_path(app)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, serde_json::to_vec(known).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

async fn all_projects(app: &AppHandle, state: &AppState) -> Result<Vec<ComposeProject>, String> {
    let live = compose::projects(&state.engine()?).await.map_err(|e| e.to_string())?;
    let _guard = KNOWN.lock().unwrap();
    let mut known = load_known(app);
    let mine = known.entry(context(state)).or_default();
    let (list, changed) = remember_projects(live, mine, |f| Path::new(f).is_file());
    known.retain(|_, list| !list.is_empty());
    if changed {
        save_known(app, &known)?;
    }
    Ok(list)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn compose_projects(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<ComposeProject>, String> {
    all_projects(&app, &state).await
}

async fn find_project(app: &AppHandle, state: &AppState, name: &str) -> Result<ComposeProject, String> {
    all_projects(app, state).await?.into_iter().find(|p| p.name == name).ok_or_else(|| format!("The Compose project {name} has no containers."))
}

/// Stops listing a project that is down. A compose file the app wrote for it is deleted with its folder.
#[tauri::command(rename_all = "snake_case")]
pub fn compose_forget(app: AppHandle, state: State<'_, AppState>, project: String) -> Result<(), String> {
    let _guard = KNOWN.lock().unwrap();
    let mut known = load_known(&app);
    let mut removed = Vec::new();
    if let Some(list) = known.get_mut(&context(&state)) {
        removed = list.iter().filter(|p| p.name == project).cloned().collect();
        list.retain(|p| p.name != project);
    }
    known.retain(|_, list| !list.is_empty());
    save_known(&app, &known)?;
    let written = compose_root(&app)?.join(&project);
    let still_used = known.values().flatten().any(|p| p.config_files.iter().any(|f| Path::new(f).starts_with(&written)));
    if compose::valid_project_name(&project) && !still_used && removed.iter().any(|p| p.config_files.iter().all(|f| Path::new(f).starts_with(&written))) {
        let _ = std::fs::remove_dir_all(&written);
    }
    let _ = app.emit(events::CHANGED, ());
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn compose_files(app: AppHandle, state: State<'_, AppState>, project: String) -> Result<Vec<ComposeFile>, String> {
    Ok(compose::read_files(&find_project(&app, &state, &project).await?))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn compose_action(
    app: AppHandle,
    state: State<'_, AppState>,
    project: String,
    action: String,
    services: Vec<String>,
    replicas: Option<u32>,
) -> Result<String, String> {
    let project = find_project(&app, &state, &project).await?;
    let (args, files) = compose::action_args(&action, &services, replicas).map_err(|e| e.to_string())?;
    if project.down && !files {
        return Err(format!("{} is down. Bring it up first.", project.name));
    }
    if files && !project.files_available {
        let where_ = project.config_files.first().cloned().unwrap_or_else(|| "an unknown location".into());
        return Err(format!("{} needs the project's compose file, which is not on this machine ({where_}).", action_label(&action)));
    }
    let mut cmd = compose::project_command(&context(&state), &project, files);
    cmd.args(args);
    run(app, new_op("compose"), cmd, None)
}

fn action_label(action: &str) -> &str {
    match action {
        "up" => "Updating the application",
        "recreate" => "Recreating the services",
        "pull" => "Pulling the images",
        "build" => "Building the services",
        "scale" => "Scaling",
        _ => "This action",
    }
}

fn compose_root(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app.path().app_local_data_dir().map_err(|e| e.to_string())?.join("compose"))
}

/// The file to hand to Compose: the chosen one, or the written YAML saved under the app's data folder. Relative paths in
/// the YAML then resolve against that folder.
fn deploy_file(app: &AppHandle, spec: &ComposeDeploy, preview: bool) -> Result<String, String> {
    if !spec.project.is_empty() && !compose::valid_project_name(&spec.project) {
        return Err("Project names use lowercase letters, digits, dashes and underscores, and start with a letter or digit.".into());
    }
    if !spec.yaml.trim().is_empty() {
        if spec.project.is_empty() {
            return Err("Name the project for the written compose file.".into());
        }
        let dir = compose_root(app)?.join(&spec.project);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let path = dir.join(if preview { ".preview.compose.yaml" } else { "compose.yaml" });
        std::fs::write(&path, &spec.yaml).map_err(|e| e.to_string())?;
        return Ok(path.to_string_lossy().to_string());
    }
    let file = spec.file.trim();
    if file.is_empty() {
        return Err("Choose a compose file or write one.".into());
    }
    if !Path::new(file).is_file() {
        return Err(format!("{file} does not exist."));
    }
    Ok(file.to_string())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn compose_preview(app: AppHandle, state: State<'_, AppState>, spec: ComposeDeploy) -> Result<ComposePreview, String> {
    let file = deploy_file(&app, &spec, true)?;
    let result = compose::preview(&context(&state), &file, &spec).await.map_err(|e| e.to_string());
    if !spec.yaml.trim().is_empty() {
        let _ = std::fs::remove_file(&file);
    }
    result
}

#[tauri::command(rename_all = "snake_case")]
pub async fn compose_deploy(app: AppHandle, state: State<'_, AppState>, spec: ComposeDeploy) -> Result<String, String> {
    let file = deploy_file(&app, &spec, false)?;
    let cmd = compose::deploy_command(&context(&state), &file, &spec);
    run(app, new_op("deploy"), cmd, None)
}

// ---------- Builds ----------

fn history_path(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app.path().app_local_data_dir().map_err(|e| e.to_string())?.join("builds").join("history.json"))
}

fn load_history(app: &AppHandle) -> Vec<BuildRecord> {
    history_path(app).ok().and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_history(app: &AppHandle, history: &[BuildRecord]) -> Result<(), String> {
    let path = history_path(app)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, serde_json::to_vec(history).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn record_build(app: &AppHandle, record: BuildRecord) {
    let _guard = HISTORY.lock().unwrap();
    let mut history = load_history(app);
    history.retain(|r| r.id != record.id);
    history.insert(0, record);
    history.truncate(HISTORY_LEN);
    let _ = save_history(app, &history);
}

fn image_digest(metadata: &Path) -> String {
    std::fs::read(metadata)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["containerimage.digest"].as_str().map(str::to_string))
        .unwrap_or_default()
}

#[tauri::command(rename_all = "snake_case")]
pub fn dockerfile_info(spec: BuildSpec) -> DockerfileInfo {
    compose::dockerfile_info(&spec)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn build_start(app: AppHandle, state: State<'_, AppState>, spec: BuildSpec) -> Result<String, String> {
    if spec.context.trim().is_empty() || !Path::new(spec.context.trim()).is_dir() {
        return Err("Choose the folder to build.".into());
    }
    let info = compose::dockerfile_info(&spec);
    if !info.exists {
        return Err(format!("{} does not exist.", info.path));
    }
    let id = new_op("build");
    let metadata = std::env::temp_dir().join(format!("cd-{id}.json"));
    let selected = context(&state);
    let endpoint = state.manager.engine().filter(|e| e.context == selected).map(|e| e.endpoint).unwrap_or_default();
    let cmd = compose::build_command(&selected, &spec, &metadata);
    let started = now_secs();
    let record = BuildRecord { id: id.clone(), endpoint: endpoint.clone(), started, spec: spec.clone(), status: "running".into(), ..Default::default() };
    record_build(&app, record.clone());
    let record_id = id.clone();
    let on_done: OnDone = Box::new(move |app, result, lines| {
        let progress = cd_models::build_progress(lines);
        let status = if result.success {
            "succeeded"
        } else if result.cancelled {
            "cancelled"
        } else {
            "failed"
        };
        let error = if result.success || result.cancelled {
            String::new()
        } else if progress.error.is_empty() {
            result.error.clone()
        } else {
            progress.error.clone()
        };
        record_build(
            app,
            BuildRecord {
                id: record_id,
                endpoint,
                started,
                duration_ms: result.duration_ms,
                spec,
                status: status.into(),
                steps: progress.instructions(),
                cached: progress.cached(),
                error,
                digest: image_digest(&metadata),
                log: lines[lines.len().saturating_sub(HISTORY_LINES)..].to_vec(),
            },
        );
        let _ = std::fs::remove_file(&metadata);
    });
    let started_op = run(app.clone(), id.clone(), cmd, Some(on_done));
    if let Err(e) = &started_op {
        record_build(&app, BuildRecord { status: "failed".into(), error: e.clone(), ..record });
    }
    started_op
}

#[tauri::command(rename_all = "snake_case")]
pub fn build_history(app: AppHandle) -> Vec<BuildRecord> {
    let _guard = HISTORY.lock().unwrap();
    let mut history = load_history(&app);
    // A build the app was closed during never finished.
    let running = CANCELS.lock().unwrap();
    for record in history.iter_mut().filter(|r| r.status == "running" && !running.contains_key(&r.id)) {
        record.status = "cancelled".into();
    }
    history
}

#[tauri::command(rename_all = "snake_case")]
pub fn build_history_remove(app: AppHandle, id: Option<String>) -> Result<(), String> {
    let _guard = HISTORY.lock().unwrap();
    let mut history = load_history(&app);
    match id {
        Some(id) => history.retain(|r| r.id != id),
        None => history.retain(|r| r.status == "running" && CANCELS.lock().unwrap().contains_key(&r.id)),
    }
    save_history(&app, &history)
}

// ---------- File dialog ----------

/// The system's open dialog for a folder or a file, owned by the app window.
#[tauri::command(rename_all = "snake_case")]
pub async fn pick_path(window: tauri::WebviewWindow, folder: bool, title: String, start: Option<String>, filters: Vec<KeyValue>) -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        let owner = window.hwnd().map(|h| h.0 as isize).unwrap_or_default();
        let (tx, rx) = tokio::sync::oneshot::channel();
        // The dialog needs a single-threaded COM apartment of its own.
        std::thread::spawn(move || {
            let _ = tx.send(dialog::pick(owner, folder, &title, start.as_deref().unwrap_or_default(), &filters));
        });
        rx.await.map_err(|e| e.to_string())?
    }
    #[cfg(target_os = "macos")]
    {
        // Every file can be chosen: the filters are Windows patterns, and names like Dockerfile have no type.
        let _ = (window, filters);
        let out = Command::new("osascript")
            .args(["-e", &pick_script(folder, &title, start.as_deref().unwrap_or_default())])
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim_end_matches('\n').to_string();
            return Ok(Some(if path.len() > 1 { path.trim_end_matches('/').to_string() } else { path }));
        }
        let error = String::from_utf8_lossy(&out.stderr).trim().to_string();
        // -128: the user cancelled.
        if error.contains("(-128)") { Ok(None) } else { Err(error) }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (window, folder, title, start, filters);
        Err("Type the path; there is no file dialog on this system.".into())
    }
}

/// The AppleScript that shows the macOS open dialog and prints the chosen path. It starts in `start`, or in the
/// folder of that file, when it exists.
#[cfg(target_os = "macos")]
fn pick_script(folder: bool, title: &str, start: &str) -> String {
    use cd_engine::platform::applescript_string;
    let start = std::path::Path::new(start);
    let dir = if start.is_dir() { Some(start) } else { start.parent() }.filter(|d| d.is_absolute() && d.is_dir());
    let location = dir.map(|d| format!(" default location (POSIX file {})", applescript_string(&d.to_string_lossy()))).unwrap_or_default();
    let what = if folder { "folder" } else { "file" };
    format!("activate\nPOSIX path of (choose {what} with prompt {}{location})", applescript_string(title))
}

#[cfg(windows)]
mod dialog {
    use cd_models::KeyValue;
    use windows::core::{HRESULT, HSTRING, PCWSTR};
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
    use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE};
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FileOpenDialog, IFileOpenDialog, IShellItem, SHCreateItemFromParsingName, FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_PATHMUSTEXIST, FOS_PICKFOLDERS,
        SIGDN_FILESYSPATH,
    };

    pub fn pick(owner: isize, folder: bool, title: &str, start: &str, filters: &[KeyValue]) -> Result<Option<String>, String> {
        unsafe {
            let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            let result = show(owner, folder, title, start, filters);
            if init.is_ok() {
                CoUninitialize();
            }
            result.map_err(|e| e.message())
        }
    }

    unsafe fn show(owner: isize, folder: bool, title: &str, start: &str, filters: &[KeyValue]) -> windows::core::Result<Option<String>> {
        let dialog: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)?;
        let mut options = dialog.GetOptions()? | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST;
        options |= if folder { FOS_PICKFOLDERS } else { FOS_FILEMUSTEXIST };
        dialog.SetOptions(options)?;
        dialog.SetTitle(&HSTRING::from(title))?;
        let names: Vec<(HSTRING, HSTRING)> = filters.iter().map(|f| (HSTRING::from(f.key.as_str()), HSTRING::from(f.value.as_str()))).collect();
        if !folder && !names.is_empty() {
            let specs: Vec<COMDLG_FILTERSPEC> = names.iter().map(|(n, s)| COMDLG_FILTERSPEC { pszName: PCWSTR(n.as_ptr()), pszSpec: PCWSTR(s.as_ptr()) }).collect();
            dialog.SetFileTypes(&specs)?;
        }
        if !start.is_empty() {
            if let Ok(item) = SHCreateItemFromParsingName::<_, _, IShellItem>(&HSTRING::from(start), None) {
                let _ = dialog.SetFolder(&item);
            }
        }
        let owner = (owner != 0).then_some(HWND(owner as *mut _));
        if let Err(e) = dialog.Show(owner) {
            return if e.code() == HRESULT::from_win32(ERROR_CANCELLED.0) { Ok(None) } else { Err(e) };
        }
        let path = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let text = path.to_string().unwrap_or_default();
        CoTaskMemFree(Some(path.0 as *const _));
        Ok(Some(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn the_open_dialog_script_quotes_text_and_starts_in_an_existing_folder() {
        assert_eq!(pick_script(true, "Say \"hi\"", ""), "activate\nPOSIX path of (choose folder with prompt \"Say \\\"hi\\\"\")");
        assert_eq!(pick_script(false, "File", "/usr/none.txt"), "activate\nPOSIX path of (choose file with prompt \"File\" default location (POSIX file \"/usr\"))");
        assert!(!pick_script(true, "Folder", "/no/such/dir").contains("default location"));
    }


    #[test]
    fn failures_are_explained_by_their_error_line() {
        let lines: Vec<String> =
            ["#8 [4/4] RUN npm run build", "ERROR: failed to solve: exit code: 2", "------", ""].iter().map(|s| s.to_string()).collect();
        assert_eq!(failure_text(&lines), "ERROR: failed to solve: exit code: 2");
        assert_eq!(failure_text(&["no such service: wbe".to_string()]), "no such service: wbe");
    }
}
