//! Desktop-only inspection of immutable IDs on the selected engine. Never resolve registry references here.

use super::{image_folder, load_reports, run_bounded, run_with_status, REPORTS, REPORT_LIMIT};
use crate::{err, AppState};
use cd_engine::Engine;
use cd_models::{ImageComparison, ImageLayers, ImageSnapshot, PathRevision};
use serde::Deserialize;
use std::io::Read;
use tauri::{AppHandle, State};
use tokio::process::Command;

async fn local_image(engine: &Engine, id: &str) -> Result<ImageSnapshot, String> {
    let hash = id.strip_prefix("sha256:").unwrap_or(id);
    if hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("Select a local image by its full image ID.".into());
    }
    let image = engine.docker().inspect_image(id).await.map_err(err)?;
    if image.id.as_deref() != Some(id) {
        return Err("The selected image has changed.".into());
    }
    let platform = [image.os, image.architecture, image.variant]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    Ok(ImageSnapshot {
        id: id.into(),
        platform,
        size: image.size.and_then(|n| n.try_into().ok()).ok_or("Image size unavailable.")?,
        layers: image.root_fs.and_then(|fs| fs.layers).ok_or("Layer digests unavailable.")?,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_efficiency(state: State<'_, AppState>, id: String) -> Result<(ImageLayers, u64), String> {
    let engine = state.engine()?;
    local_image(&engine, &id).await?;
    engine.image_efficiency(&id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_compare(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    other: String,
) -> Result<ImageComparison, String> {
    let engine = state.engine()?;
    let (base, target) = tokio::try_join!(local_image(&engine, &id), local_image(&engine, &other))?;
    let (left, right) = (image_folder(&app, &id)?, image_folder(&app, &other)?);
    tokio::task::spawn_blocking(move || {
        let _guard = REPORTS.lock().unwrap();
        let a = load_reports(&left, &id, false);
        let b = load_reports(&right, &other, false);
        drop(_guard);
        ImageComparison::new(base, target, &a, &b)
    })
    .await
    .map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_path_history(state: State<'_, AppState>, id: String, path: String) -> Result<Vec<PathRevision>, String> {
    let engine = state.engine()?;
    local_image(&engine, &id).await?;
    engine.image_path_history(&id, &path).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_text_pair(
    state: State<'_, AppState>,
    id: String,
    other: String,
    path: String,
    left_layer: Option<u32>,
    right_layer: Option<u32>,
) -> Result<(Option<String>, Option<String>), String> {
    let engine = state.engine()?;
    local_image(&engine, &id).await?;
    if id != other {
        local_image(&engine, &other).await?;
    }
    let left = engine
        .image_text(&id, left_layer, &path)
        .await
        .map_err(|e| format!("Before: {e}"))?;
    let right = engine
        .image_text(&other, right_layer, &path)
        .await
        .map_err(|e| format!("After: {e}"))?;
    Ok((left, right))
}

#[derive(Deserialize)]
struct DiveReport {
    image: DiveImage,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiveImage {
    efficiency_score: f64,
    inefficient_bytes: u64,
    file_reference: Option<Vec<DiveFile>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiveFile {
    file: String,
    count: u64,
    size_bytes: u64,
}

fn dive_summary(reader: impl Read) -> Result<String, String> {
    let report: DiveReport = serde_json::from_reader(reader).map_err(|e| format!("Invalid Dive JSON: {e}"))?;
    let image = report.image;
    let mut summary = format!(
        "Dive efficiency: {:.1}%\nInefficient bytes: {} (Dive estimate, not reclaimable space)",
        image.efficiency_score * 100.0,
        image.inefficient_bytes
    );
    for f in image.file_reference.into_iter().flatten().take(30) {
        summary.push_str(&format!("\n{} bytes · {} references · {}", f.size_bytes, f.count, f.file));
    }
    Ok(summary)
}

fn dive_command(archive: &std::path::Path, output: &std::path::Path) -> Command {
    let mut cmd = Command::new("dive");
    cmd.args(["--source", "docker-archive", "--json"]).arg(output).arg(archive);
    cmd
}

fn dredge_command(endpoint: &str, id: &str, other: Option<&str>) -> Command {
    let mut cmd = Command::new("dredge");
    cmd.arg("image");
    match other {
        Some(target) => {
            cmd.args(["compare", "semantic"])
                .arg(format!("docker://{id}"))
                .arg(format!("docker://{target}"))
                .args(["--scope", "files", "--limit", "100", "--no-color"]);
        }
        None => {
            cmd.arg("ls")
                .arg(format!("docker://{id}"))
                .args(["--long", "--provenance", "--show-deleted"]);
        }
    }
    cmd.arg("--docker-host").arg(endpoint);
    cmd
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_analysis_tool(
    state: State<'_, AppState>,
    id: String,
    other: Option<String>,
    tool: String,
) -> Result<String, String> {
    let engine = state.engine()?;
    local_image(&engine, &id).await?;
    match tool.as_str() {
        "dive" if other.is_none() => {
            let archive = engine.image_archive(&id).await.map_err(err)?;
            let dir = tempfile::tempdir().map_err(err)?;
            let output = dir.path().join("report.json");
            run_bounded(&mut dive_command(&archive, &output), REPORT_LIMIT).await?;
            tokio::task::spawn_blocking(move || {
                let _dir = dir;
                let file = std::fs::File::open(output).map_err(err)?;
                if file.metadata().map_err(err)?.len() > 128 * 1024 * 1024 {
                    return Err("Dive report exceeds 128 MiB.".into());
                }
                dive_summary(std::io::BufReader::new(file))
            })
            .await
            .map_err(err)?
        }
        "dredge" => {
            if let Some(target) = &other {
                local_image(&engine, target).await?;
            }
            let mut command = dredge_command(&engine.endpoint, &id, other.as_deref());
            // Semantic comparison exits 2 for a complete comparison with differences.
            let accepted: &[i32] = if other.is_some() { &[0, 2] } else { &[0] };
            let bytes = run_with_status(&mut command, 1024 * 1024, accepted).await?;
            String::from_utf8(bytes).map_err(err)
        }
        _ => Err("Unsupported image analysis tool.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn tool_sources_are_local_and_arguments_are_not_shell_strings() {
        let args = |c: Command| {
            c.as_std()
                .get_args()
                .map(|s| s.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        let dive = args(dive_command(Path::new("with spaces.tar"), Path::new("report.json")));
        assert_eq!(
            dive,
            ["--source", "docker-archive", "--json", "report.json", "with spaces.tar"]
        );
        let dredge = args(dredge_command("unix:///a b", "sha256:a", Some("sha256:b")));
        assert_eq!(
            &dredge[..5],
            ["image", "compare", "semantic", "docker://sha256:a", "docker://sha256:b"]
        );
        assert_eq!(&dredge[dredge.len() - 2..], ["--docker-host", "unix:///a b"]);
    }

    #[test]
    fn dive_reports_show_repeated_paths_not_raw_layer_contents() {
        let json = br#"{"layer":[{"fileList":[{"path":"raw"}]}],"image":{"efficiencyScore":0.875,"inefficientBytes":12,"fileReference":[{"count":2,"sizeBytes":12,"file":"/cache"}]}}"#;
        let summary = dive_summary(&json[..]).unwrap();
        assert!(summary.contains("87.5%") && summary.contains("12 bytes") && summary.contains("/cache"));
        assert!(!summary.contains("raw"));
        assert!(dive_summary(&b"{}"[..]).is_err());
    }

    #[tokio::test]
    async fn missing_tool_is_not_an_empty_analysis() {
        let dir = tempfile::tempdir().unwrap();
        let mut command = Command::new(dir.path().join("not-installed"));
        let error = run_bounded(&mut command, 1024).await.unwrap_err();
        assert!(error.contains("not installed") && error.contains("PATH"));
    }
}
