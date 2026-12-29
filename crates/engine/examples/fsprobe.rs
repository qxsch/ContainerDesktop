//! Diagnostic for the file system and terminal backends against the live engine.
//! Run with `cargo run -p cd-engine --example fsprobe -- <running-container> <volume> <image>`.

use cd_engine::{contexts, exec::Terminal, Engine};
use cd_models::{FsTarget, ImageLayers};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn show(listing: &cd_models::FsListing, limit: usize) {
    println!(
        "  {} entries (truncated={}, write={}, manage={}) notice={:?}",
        listing.entries.len(),
        listing.truncated,
        listing.can_write,
        listing.can_manage,
        listing.notice
    );
    for e in listing.entries.iter().take(limit) {
        println!(
            "    {:?} {:<10} {:>9} {} {:<12} {}{}",
            e.kind,
            e.mode,
            e.size,
            e.mtime,
            e.owner,
            e.name,
            e.link_target.as_ref().map(|t| format!(" -> {t}")).unwrap_or_default()
        );
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let (container, volume, image) = (args[1].clone(), args[2].clone(), args[3].clone());
    let context = contexts::current_context();
    let endpoint = contexts::endpoint_for(&context).unwrap_or_else(contexts::default_endpoint);
    let engine = Engine::connect(&context, &endpoint).await?;

    println!("== running container {container}");
    let c = FsTarget::Container { id: container.clone() };
    show(&engine.fs_list(&c, "/").await?, 6);
    show(&engine.fs_list(&c, "/etc/nginx").await?, 4);
    let f = engine.fs_read(&c, "/etc/hostname").await?;
    println!("  read /etc/hostname -> {:?} {:?}", f.content, f.text);
    engine.fs_write(&c, "/tmp/cd-probe.txt", "hello from the probe\n").await?;
    let f = engine.fs_read(&c, "/tmp/cd-probe.txt").await?;
    println!("  write+read -> {:?} mode={} owner={}", f.text, f.mode, f.owner);
    engine.fs_mkdir(&c, "/tmp/cd-probe-dir").await?;
    engine.fs_rename(&c, "/tmp/cd-probe.txt", "/tmp/cd-probe-dir/renamed.txt").await?;
    show(&engine.fs_list(&c, "/tmp/cd-probe-dir").await?, 5);
    let saved = engine.fs_download(&c, "/tmp/cd-probe-dir/renamed.txt", &std::env::temp_dir().join("cd-probe-dl")).await?;
    println!("  downloaded to {}", saved.display());
    engine.fs_delete(&c, "/tmp/cd-probe-dir").await?;
    println!("  after delete: {:?}", engine.fs_read(&c, "/tmp/cd-probe-dir/renamed.txt").await.err().map(|e| e.to_string()));

    println!("== symlink dir + file via exec");
    show(&engine.fs_list(&c, "/var").await?, 8);

    println!("== volume {volume}");
    let v = FsTarget::Volume { name: volume.clone() };
    show(&engine.fs_list(&v, "/").await?, 10);
    engine.fs_write(&v, "/probe-note.txt", "volume write works\n").await?;
    println!("  read back: {:?}", engine.fs_read(&v, "/probe-note.txt").await?.text);
    engine.fs_delete(&v, "/probe-note.txt").await?;
    engine.fs_close(&v).await?;

    println!("== image {image}");
    let t = std::time::Instant::now();
    let layers: ImageLayers = engine.image_layers(&image).await?;
    println!("  platform={} total={} layers={} (prepared in {:?})", layers.platform, layers.total_size, layers.layers.len(), t.elapsed());
    for l in &layers.layers {
        println!("    idx={:?} size={:>10} files={:>5} {}", l.index, l.size, l.files, l.created_by.chars().take(70).collect::<String>());
    }
    let img = FsTarget::Image { id: image.clone(), layer: None };
    show(&engine.fs_list(&img, "/").await?, 25);
    show(&engine.fs_list(&img, "/etc/nginx").await?, 6);
    let f = engine.fs_read(&img, "/etc/nginx/nginx.conf").await?;
    println!("  nginx.conf {:?} {} bytes, first line: {:?}", f.content, f.size, f.text.as_deref().and_then(|t| t.lines().next()));
    let last = FsTarget::Image { id: image.clone(), layer: layers.layers.iter().rev().find_map(|l| l.index) };
    show(&engine.fs_list(&last, "/").await?, 8);

    println!("== stopped container without a shell (archive fallback)");
    if let Some(stopped) = args.get(4) {
        let s = FsTarget::Container { id: stopped.clone() };
        show(&engine.fs_list(&s, "/").await?, 10);
        let f = engine.fs_read(&s, "/hello").await;
        println!("  read /hello -> {:?}", f.map(|f| (f.content, f.size)).map_err(|e| e.to_string()));
    }

    println!("== terminal");
    let output = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = output.clone();
    let term = Terminal::start(&engine, &container, "probe".into(), 100, 30, move |o| {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD.decode(o.data).unwrap_or_default();
        sink.lock().unwrap().push(format!("{}{}", String::from_utf8_lossy(&bytes), if o.ended { format!("<ended {:?}>", o.exit_code) } else { String::new() }));
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(700)).await;
    term.write(b"echo terminal-works $((6*7))\n".to_vec());
    tokio::time::sleep(Duration::from_millis(600)).await;
    term.resize(120, 40).await;
    term.write(b"stty size\nexit\n".to_vec());
    tokio::time::sleep(Duration::from_millis(1200)).await;
    println!("{}", output.lock().unwrap().join("").replace('\r', ""));
    Ok(())
}
