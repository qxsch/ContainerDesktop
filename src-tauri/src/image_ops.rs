//! Local image operations: pulling, saving and loading images run as background jobs that go on while the window
//! shows other pages; retagging; the pins that protect images from pruning; and the prune that honours them.
//!
//! Files are chosen in a native dialog that this module opens itself, so the window never hands in a path to write
//! or read. Pulls use the same registry access settings as the registry browser.

use crate::{err, AppState};
use cd_engine::image_pins::PinStore;
use cd_engine::Engine;
use cd_models::{
    archive_name, events, normalize_image_id, parse_reference, short_id, ImageJob, ImageJobKind, ImageJobState, ImagePin, ImagePrune, KeyValue, PullProgress,
    Retagged,
};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter as _, Manager as _, State};
use tokio::sync::Notify;

/// Finished jobs that stay listed, for the window to show what happened while it was elsewhere.
const KEEP_FINISHED: usize = 12;

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

// ---------- The job table ----------

struct Entry {
    job: ImageJob,
    cancel: Arc<Notify>,
}

/// Every job the app started, running or finished. The table is plain data so its rules can be tested.
#[derive(Default)]
struct JobTable {
    entries: Vec<Entry>,
    next: u64,
}

impl JobTable {
    fn add(&mut self, (context, endpoint): (&str, &str), kind: ImageJobKind, subject: &str, path: &str, status: &str, started: i64) -> (ImageJob, Arc<Notify>) {
        self.next += 1;
        let prefix = match kind {
            ImageJobKind::Pull => "pull",
            ImageJobKind::Save => "save",
            ImageJobKind::Load => "load",
        };
        let job = ImageJob {
            id: format!("{prefix}-{started}-{}", self.next),
            kind,
            context: context.to_owned(),
            endpoint: endpoint.to_owned(),
            subject: subject.to_string(),
            path: path.to_string(),
            status: status.to_string(),
            started,
            ..Default::default()
        };
        let cancel = Arc::new(Notify::new());
        self.entries.push(Entry { job: job.clone(), cancel: cancel.clone() });
        self.trim();
        (job, cancel)
    }

    /// The finished jobs that ended longest ago make room once there are too many; a running job is never dropped.
    fn trim(&mut self) {
        let mut finished: Vec<(i64, usize)> = self.entries.iter().enumerate().filter(|(_, e)| !e.job.running()).map(|(at, e)| (e.job.finished, at)).collect();
        if finished.len() <= KEEP_FINISHED {
            return;
        }
        finished.sort();
        let dropped: Vec<usize> = finished[..finished.len() - KEEP_FINISHED].iter().map(|(_, at)| *at).collect();
        let mut at = 0;
        self.entries.retain(|_| {
            at += 1;
            !dropped.contains(&(at - 1))
        });
    }

    fn change(&mut self, id: &str, change: impl FnOnce(&mut ImageJob)) -> Option<ImageJob> {
        let entry = self.entries.iter_mut().find(|e| e.job.id == id)?;
        // A job that has ended stays as it ended, even when a late progress report arrives.
        if entry.job.running() {
            change(&mut entry.job);
        }
        let job = entry.job.clone();
        self.trim();
        Some(job)
    }

    fn running_pull(&self, endpoint: &str, reference: &str) -> Option<ImageJob> {
        self.entries.iter().map(|e| &e.job)
            .find(|j| j.kind == ImageJobKind::Pull && j.running() && j.endpoint == endpoint && j.subject == reference).cloned()
    }

    fn cancel(&self, id: &str) {
        if let Some(entry) = self.entries.iter().find(|e| e.job.id == id && e.job.running()) {
            entry.cancel.notify_one();
        }
    }

    fn dismiss(&mut self, id: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.job.id != id || e.job.running());
        self.entries.len() != before
    }

    fn jobs(&self) -> Vec<ImageJob> {
        self.entries.iter().map(|e| e.job.clone()).collect()
    }
}

static JOBS: LazyLock<Mutex<JobTable>> = LazyLock::new(|| Mutex::new(JobTable::default()));

fn table() -> std::sync::MutexGuard<'static, JobTable> {
    JOBS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Changes a job and tells the window how it stands now.
fn update(app: &AppHandle, id: &str, change: impl FnOnce(&mut ImageJob)) {
    let snapshot = table().change(id, change);
    if let Some(job) = snapshot {
        let _ = app.emit(events::IMAGE_JOB, job);
    }
}

/// Runs the work in the background and records how it ended. A cancelled job drops its work at the next await, which
/// closes the request to the engine and, for an archive, removes the file that was being written.
fn run_job<Fut>(app: AppHandle, job: &ImageJob, cancel: Arc<Notify>, work: Fut)
where
    Fut: Future<Output = Result<String, String>> + Send + 'static,
{
    let _ = app.emit(events::IMAGE_JOB, job);
    let id = job.id.clone();
    tauri::async_runtime::spawn(async move {
        let outcome = tokio::select! {
            result = work => Some(result),
            _ = cancel.notified() => None,
        };
        update(&app, &id, |job| {
            job.finished = now();
            match outcome {
                None => {
                    job.state = ImageJobState::Cancelled;
                    job.status = "Cancelled".into();
                }
                Some(Ok(detail)) => {
                    job.state = ImageJobState::Done;
                    job.status = "Done".into();
                    job.detail = detail;
                    if job.total == 0 {
                        job.total = job.current;
                    }
                    job.current = job.total;
                    job.layers_done = job.layers;
                }
                Some(Err(e)) => {
                    job.state = ImageJobState::Failed;
                    job.status = "Failed".into();
                    job.error = e;
                }
            }
        });
        let _ = app.emit(events::CHANGED, ());
    });
}

#[tauri::command(rename_all = "snake_case")]
pub fn image_jobs() -> Vec<ImageJob> {
    table().jobs()
}

#[tauri::command(rename_all = "snake_case")]
pub fn image_job_cancel(id: String) {
    table().cancel(&id);
}

/// Takes a finished job off the list. A running job stays; cancel it first.
#[tauri::command(rename_all = "snake_case")]
pub fn image_job_dismiss(id: String) -> bool {
    table().dismiss(&id)
}

// ---------- Pull ----------

async fn pull_job(app: AppHandle, engine: Engine, id: String, reference: String) -> Result<String, String> {
    let report = {
        let (app, id) = (app.clone(), id.clone());
        move |progress: PullProgress| {
            update(&app, &id, |job| {
                job.status = progress.status;
                job.current = progress.current;
                job.total = progress.total;
                job.layers = progress.layers;
                job.layers_done = progress.layers_done;
            })
        }
    };
    let previous = engine.image_id_of(&reference).await.map_err(err);
    engine.registry_pull(&reference, &report).await.map_err(err)?;
    let current = engine.inspect_image(&reference).await.map(|image| image.id).map_err(err)?;
    let rollback = previous.and_then(|previous| crate::image_updates::record_pull(&app, &engine, &reference, previous.as_deref(), &current));
    if let Err(reason) = rollback {
        update(&app, &id, |job| job.error = format!("The pull succeeded, but rollback could not be recorded: {reason}"));
    }
    crate::image_updates::refresh_tag(&engine, &reference).await;
    Ok(current)
}

/// Starts pulling an image as a background job and returns it: the one entry point for every pull of the app, so local
/// and registry pulls share one progress path (the `IMAGE_JOB` event, `image_jobs`, cancel, the dock and the dialog).
/// The pull goes on without the window; asking for the same image again joins the pull that is running. The reference
/// is checked here, so a typo never reaches the engine.
pub(crate) fn begin_pull(app: &AppHandle, engine: Engine, reference: &str) -> Result<ImageJob, String> {
    let reference = parse_reference(reference)?.reference();
    let (job, cancel) = {
        let mut jobs = table();
        if let Some(running) = jobs.running_pull(&engine.endpoint, &reference) {
            return Ok(running);
        }
        jobs.add((&engine.context, &engine.endpoint), ImageJobKind::Pull, &reference, "", "Starting", now())
    };
    run_job(app.clone(), &job, cancel, pull_job(app.clone(), engine, job.id.clone(), reference));
    Ok(job)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_pull(app: AppHandle, state: State<'_, AppState>, reference: String) -> Result<ImageJob, String> {
    begin_pull(&app, state.engine()?, &reference)
}

// ---------- Save and load ----------

fn archive_filters() -> Vec<KeyValue> {
    let kv = |key: &str, value: &str| KeyValue { key: key.into(), value: value.into() };
    vec![kv("Image archives", "*.tar;*.tar.gz;*.tgz;*.tar.xz;*.tar.bz2;*.tar.zst"), kv("All files", "*.*")]
}

fn file_name(path: &Path) -> String {
    path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| path.display().to_string())
}

/// Saves images into one TAR archive. Asks where in a native dialog and returns nothing when that is cancelled. Each
/// image is saved with all of its tags (an untagged one by its ID), so loading the archive brings the names back.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_save(app: AppHandle, state: State<'_, AppState>, window: tauri::WebviewWindow, images: Vec<String>) -> Result<Option<ImageJob>, String> {
    let engine = state.engine()?;
    let wanted: Vec<String> = images.iter().map(|id| normalize_image_id(id)).collect();
    if wanted.is_empty() {
        return Err("Choose the images to save.".into());
    }
    let known = engine.images().await.map_err(err)?;
    let (mut names, mut labels) = (Vec::<String>::new(), Vec::<String>::new());
    for id in &wanted {
        let image = known.iter().find(|i| normalize_image_id(&i.id) == *id).ok_or("An image to save is no longer there.")?;
        labels.push(image.repo_tags.first().cloned().unwrap_or_else(|| image.id.clone()));
        for name in if image.repo_tags.is_empty() { vec![image.id.clone()] } else { image.repo_tags.clone() } {
            if !names.contains(&name) {
                names.push(name);
            }
        }
    }
    let start_in = app.path().download_dir().ok();
    let Some(destination) = dialog::choose_save(&window, "Save images to a TAR archive", &archive_name(&labels), start_in).await? else {
        return Ok(None);
    };
    let (job, cancel) = table().add(
        (&engine.context, &engine.endpoint), ImageJobKind::Save, &file_name(&destination), &destination.to_string_lossy(), "Writing", now(),
    );
    let work = {
        let (app, id) = (app.clone(), job.id.clone());
        async move {
            let report = {
                let (app, id) = (app.clone(), id.clone());
                move |written: u64| update(&app, &id, |job| job.current = written)
            };
            engine.images_save(&names, &destination, &report).await.map_err(err)?;
            Ok(destination.to_string_lossy().to_string())
        }
    };
    run_job(app, &job, cancel, work);
    Ok(Some(job))
}

/// Loads the images of a TAR archive the user picks in a native dialog; nothing happens when that is cancelled.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_load(app: AppHandle, state: State<'_, AppState>, window: tauri::WebviewWindow) -> Result<Option<ImageJob>, String> {
    let engine = state.engine()?;
    let start_in = app.path().download_dir().ok().map(|d| d.to_string_lossy().to_string());
    let Some(picked) = crate::ops::pick_path(window, false, "Load images from a TAR archive".into(), start_in, archive_filters()).await? else {
        return Ok(None);
    };
    let source = PathBuf::from(picked);
    let (job, cancel) = table().add(
        (&engine.context, &engine.endpoint), ImageJobKind::Load, &file_name(&source), &source.to_string_lossy(), "Sending", now(),
    );
    let work = {
        let (app, id) = (app.clone(), job.id.clone());
        async move {
            let report = {
                let (app, id) = (app.clone(), id.clone());
                move |sent: u64, total: u64| {
                    update(&app, &id, |job| {
                        job.current = sent;
                        job.total = total;
                        job.status = if sent >= total { "Importing" } else { "Sending" }.into();
                    })
                }
            };
            Ok(engine.images_load(&source, &report).await.map_err(err)?.join("\n"))
        }
    };
    run_job(app, &job, cancel, work);
    Ok(Some(job))
}

// ---------- Retag ----------

/// Adds a tag to an image, or moves it there when another image has it. `remove_old` is one of the image's own tags
/// to take off again, which makes it a rename.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_retag(state: State<'_, AppState>, id: String, target: String, remove_old: Option<String>) -> Result<Retagged, String> {
    state.engine()?.image_tag(&id, &target, remove_old.as_deref()).await.map_err(err)
}

// ---------- Pins ----------

// Serialize the engine inventory read with changes to its pins and with prune.
static PINS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(crate) fn pin_key(engine: &Engine) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(&engine.endpoint))
}

fn pin_store(app: &AppHandle) -> Result<PinStore, String> {
    Ok(PinStore::new(app.path().app_local_data_dir().map_err(err)?.join("image-pins.json")))
}

/// The pinned images of the engine that is selected. Pins of images the engine no longer has are dropped on the way.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_pins(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<ImagePin>, String> {
    let engine = state.engine()?;
    let store = pin_store(&app)?;
    let _guard = PINS.lock().await;
    let key = pin_key(&engine);
    let present = engine.image_ids().await.map_err(err)?;
    store.forget_missing(&key, &present).map_err(err)?;
    store.list(&key).map_err(err)
}

/// Takes the pins of images that are gone off the list, so a later pull of the same content is not silently protected.
/// It is a tidy-up: a failure leaves the pins as they were, which only ever protects more.
pub async fn drop_stale_pins(app: &AppHandle, engine: &Engine) {
    let _guard = PINS.lock().await;
    let (Ok(store), Ok(present)) = (pin_store(app), engine.image_ids().await) else { return };
    let _ = store.forget_missing(&pin_key(engine), &present);
}

/// Pins or unpins an image of the selected engine, and returns that engine's pins.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_pin(app: AppHandle, state: State<'_, AppState>, id: String, pinned: bool) -> Result<Vec<ImagePin>, String> {
    let engine = state.engine()?;
    let store = pin_store(&app)?;
    let _guard = PINS.lock().await;
    let key = pin_key(&engine);
    if !pinned {
        return store.unpin(&key, &id).map_err(err);
    }
    // The ID comes from the engine, so the pin is on the image itself and not on a name that can move.
    let image = engine.inspect_image(&id).await.map_err(err)?;
    let label = image.repo_tags.first().cloned().unwrap_or_else(|| short_id(&image.id));
    store.pin(&key, &image.id, &label, now()).map_err(err)
}

/// The app's image prune. Without pins or rollback points this is exactly the engine's own prune. Otherwise the images
/// are removed one by one, leaving the pinned ones and those a rollback may need out. Pins or rollback points that
/// cannot be read stop the prune, as those images could go otherwise.
pub async fn prune(app: &AppHandle, engine: &Engine, all_unused: bool) -> Result<ImagePrune, String> {
    let _guard = PINS.lock().await;
    let mut keep = pin_store(app)?.ids(&pin_key(engine)).map_err(err)?;
    keep.extend(crate::image_updates::keep_ids(app, engine)?);
    if keep.is_empty() {
        let pruned = engine.prune_images(all_unused).await.map_err(err)?;
        return Ok(ImagePrune { reclaimed: pruned.reclaimed, deleted: pruned.deleted, ..Default::default() });
    }
    engine.prune_images_except(all_unused, &keep).await.map_err(err)
}

// ---------- Native save dialog ----------

mod dialog {
    use std::path::PathBuf;

    /// The system's save dialog, owned by the app window. `None` when the user cancels. An existing file is only
    /// chosen after the dialog asked whether it may be replaced.
    pub async fn choose_save(window: &tauri::WebviewWindow, title: &str, name: &str, start: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
        #[cfg(windows)]
        {
            let owner = window.hwnd().map(|h| h.0 as isize).unwrap_or_default();
            let (title, name, start) = (title.to_string(), name.to_string(), start.map(|p| p.to_string_lossy().to_string()).unwrap_or_default());
            let (tx, rx) = tokio::sync::oneshot::channel();
            // The dialog needs a single-threaded COM apartment of its own.
            std::thread::spawn(move || {
                let _ = tx.send(win::save(owner, &title, &name, &start));
            });
            Ok(rx.await.map_err(|e| e.to_string())??.map(PathBuf::from))
        }
        #[cfg(target_os = "macos")]
        {
            let _ = window;
            let out = tokio::process::Command::new("osascript")
                .args(["-e", &mac_script(title, name, start.as_deref())])
                .output()
                .await
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                let path = String::from_utf8_lossy(&out.stdout).trim_end_matches('\n').to_string();
                return Ok(Some(PathBuf::from(path)));
            }
            let error = String::from_utf8_lossy(&out.stderr).trim().to_string();
            // -128: the user cancelled.
            if error.contains("(-128)") { Ok(None) } else { Err(error) }
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            // No dialog on this system: the archive goes to the Downloads folder under a name that is free.
            let _ = (window, title);
            let folder = start.ok_or("There is no Downloads folder to save in.")?;
            Ok(Some(free_name(&folder, name)))
        }
    }

    /// `name` in `folder`, or `name (2)` and so on when that exists.
    #[cfg(not(any(windows, target_os = "macos")))]
    fn free_name(folder: &std::path::Path, name: &str) -> PathBuf {
        let (stem, extension) = name.rsplit_once('.').map_or((name, ""), |(s, e)| (s, e));
        (1..)
            .map(|n| if n == 1 { name.to_string() } else { format!("{stem} ({n}).{extension}") })
            .map(|candidate| folder.join(candidate))
            .find(|path| !path.exists())
            .unwrap_or_else(|| folder.join(name))
    }

    /// The AppleScript that shows the save panel and prints the chosen path. The panel asks before it replaces a file.
    #[cfg(target_os = "macos")]
    pub(super) fn mac_script(title: &str, name: &str, start: Option<&std::path::Path>) -> String {
        use cd_engine::platform::applescript_string;
        let location = start
            .filter(|d| d.is_absolute() && d.is_dir())
            .map(|d| format!(" default location (POSIX file {})", applescript_string(&d.to_string_lossy())))
            .unwrap_or_default();
        format!("activate\nPOSIX path of (choose file name with prompt {} default name {}{location})", applescript_string(title), applescript_string(name))
    }

    #[cfg(windows)]
    mod win {
        use windows::core::{w, HRESULT, HSTRING};
        use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
        use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE};
        use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
        use windows::Win32::UI::Shell::{FileSaveDialog, IFileSaveDialog, IShellItem, SHCreateItemFromParsingName, FOS_FORCEFILESYSTEM, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST, SIGDN_FILESYSPATH};

        pub fn save(owner: isize, title: &str, name: &str, start: &str) -> Result<Option<String>, String> {
            unsafe {
                let init = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
                let result = show(owner, title, name, start);
                if init.is_ok() {
                    CoUninitialize();
                }
                result.map_err(|e| e.message())
            }
        }

        unsafe fn show(owner: isize, title: &str, name: &str, start: &str) -> windows::core::Result<Option<String>> {
            let dialog: IFileSaveDialog = CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)?;
            dialog.SetOptions(dialog.GetOptions()? | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_OVERWRITEPROMPT)?;
            dialog.SetTitle(&HSTRING::from(title))?;
            dialog.SetFileName(&HSTRING::from(name))?;
            dialog.SetDefaultExtension(w!("tar"))?;
            dialog.SetFileTypes(&[
                COMDLG_FILTERSPEC { pszName: w!("TAR archive"), pszSpec: w!("*.tar") },
                COMDLG_FILTERSPEC { pszName: w!("All files"), pszSpec: w!("*.*") },
            ])?;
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(table: &mut JobTable, kind: ImageJobKind, subject: &str) -> ImageJob {
        table.add(("default", "engine-a"), kind, subject, "", "Starting", 100).0
    }

    #[test]
    fn jobs_get_their_own_ids_and_the_same_pull_is_found_again() {
        let mut table = JobTable::default();
        let first = add(&mut table, ImageJobKind::Pull, "nginx:latest");
        let second = add(&mut table, ImageJobKind::Save, "nginx.tar");
        assert_ne!(first.id, second.id);
        assert!(first.id.starts_with("pull-") && second.id.starts_with("save-"));
        assert_eq!(table.running_pull("engine-a", "nginx:latest").map(|j| j.id), Some(first.id.clone()));
        assert!(table.running_pull("engine-b", "nginx:latest").is_none(), "do not join a transfer on a different engine");
        assert!(table.running_pull("engine-a", "redis:7").is_none());
        assert!(table.running_pull("engine-a", "nginx.tar").is_none(), "a save is not a pull");
        table.change(&first.id, |j| j.state = ImageJobState::Done);
        assert!(table.running_pull("engine-a", "nginx:latest").is_none(), "a finished pull can be started again");
    }

    #[test]
    fn a_finished_job_is_not_changed_by_a_late_report() {
        let mut table = JobTable::default();
        let job = add(&mut table, ImageJobKind::Pull, "a");
        table.change(&job.id, |j| j.state = ImageJobState::Cancelled);
        let after = table.change(&job.id, |j| {
            j.state = ImageJobState::Running;
            j.current = 99;
        });
        assert_eq!(after.map(|j| (j.state, j.current)), Some((ImageJobState::Cancelled, 0)));
    }

    #[test]
    fn only_finished_jobs_can_be_dismissed_and_only_the_oldest_are_forgotten() {
        let mut table = JobTable::default();
        let running = add(&mut table, ImageJobKind::Pull, "long");
        assert!(!table.dismiss(&running.id), "a running job stays");
        for n in 0..KEEP_FINISHED + 5 {
            let job = add(&mut table, ImageJobKind::Load, &format!("f{n}.tar"));
            table.change(&job.id, |j| {
                j.state = ImageJobState::Done;
                j.finished = n as i64;
            });
        }
        let jobs = table.jobs();
        assert_eq!(jobs.iter().filter(|j| !j.running()).count(), KEEP_FINISHED);
        assert!(jobs.iter().any(|j| j.id == running.id), "the running job is never dropped");
        assert!(jobs.iter().all(|j| j.subject != "f0.tar") && jobs.iter().any(|j| j.subject == format!("f{}.tar", KEEP_FINISHED + 4)));
        let done = jobs.iter().find(|j| !j.running()).unwrap().id.clone();
        assert!(table.dismiss(&done));
        assert!(!table.dismiss(&done));
    }

    #[tokio::test]
    async fn cancelling_wakes_only_a_running_job() {
        let mut table = JobTable::default();
        let (job, cancel) = table.add(("default", "engine-a"), ImageJobKind::Pull, "a", "", "Starting", 1);
        table.cancel(&job.id);
        tokio::time::timeout(std::time::Duration::from_secs(1), cancel.notified()).await.expect("the job is told to stop");

        let (done, finished) = table.add(("default", "engine-a"), ImageJobKind::Pull, "b", "", "Starting", 1);
        table.change(&done.id, |j| j.state = ImageJobState::Done);
        table.cancel(&done.id);
        assert!(tokio::time::timeout(std::time::Duration::from_millis(50), finished.notified()).await.is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_save_panel_script_quotes_its_text() {
        let script = dialog::mac_script("Save \"x\"", "a b.tar", None);
        assert_eq!(script, "activate\nPOSIX path of (choose file name with prompt \"Save \\\"x\\\"\" default name \"a b.tar\")");
    }
}
