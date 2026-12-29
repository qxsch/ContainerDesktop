use super::*;
use std::sync::Mutex;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Clone, Debug)]
struct Request {
    method: String,
    /// With its query.
    path: String,
    body: Vec<u8>,
}

impl Request {
    fn route(&self) -> (&str, &str) {
        (self.method.as_str(), self.path.split('?').next().unwrap_or_default())
    }
}

struct Reply {
    status: u16,
    body: Vec<u8>,
    /// Promise more bytes than are sent and hang up, like an engine that dies in the middle of an export.
    hang_up: bool,
}

impl Reply {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self { status: 200, body: body.into(), hang_up: false }
    }
    fn status(status: u16, body: &str) -> Self {
        Self { status, body: body.as_bytes().to_vec(), hang_up: false }
    }
}

/// A stand-in for the engine's HTTP API: it answers the requests it is given routes for and remembers every request.
struct Mock {
    endpoint: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Mock {
    async fn start(route: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("tcp://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (route, seen) = (Arc::new(route), requests.clone());
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else { return };
                let (route, seen) = (route.clone(), seen.clone());
                tokio::spawn(async move {
                    let (read, mut write) = socket.into_split();
                    let mut read = BufReader::new(read);
                    loop {
                        let Some(request) = read_request(&mut read).await else { return };
                        let reply = route(&request);
                        // Version negotiation and pings are not what the tests are about.
                        if !request.path.starts_with("/version") && !request.path.starts_with("/_ping") {
                            seen.lock().unwrap().push(request);
                        }
                        let promised = reply.body.len() + if reply.hang_up { 64 } else { 0 };
                        let head = format!("HTTP/1.1 {} X\r\nContent-Type: application/json\r\nApi-Version: 1.47\r\nContent-Length: {promised}\r\n\r\n", reply.status);
                        if write.write_all(head.as_bytes()).await.is_err() || write.write_all(&reply.body).await.is_err() {
                            return;
                        }
                        if reply.hang_up {
                            return;
                        }
                    }
                });
            }
        });
        Self { endpoint, requests }
    }

    async fn engine(&self) -> Engine {
        Engine::connect("test", &self.endpoint).await.unwrap()
    }

    fn seen(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    /// The method and path (with the query) of every request, without the API version in front.
    fn calls(&self) -> Vec<String> {
        self.seen().iter().map(|r| format!("{} {}", r.method, r.path)).collect()
    }
}

async fn read_request(read: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Option<Request> {
    let mut line = String::new();
    read.read_line(&mut line).await.ok().filter(|n| *n > 0)?;
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next()?.to_string(), parts.next()?.to_string());
    let (mut length, mut chunked) = (0usize, false);
    loop {
        let mut header = String::new();
        read.read_line(&mut header).await.ok()?;
        let header = header.trim_end();
        if header.is_empty() {
            break;
        }
        let (name, value) = header.split_once(':')?;
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.trim().parse().ok()?,
            "transfer-encoding" => chunked = value.contains("chunked"),
            _ => {}
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size = String::new();
            read.read_line(&mut size).await.ok()?;
            let size = usize::from_str_radix(size.trim().split(';').next()?, 16).ok()?;
            let mut chunk = vec![0u8; size + 2];
            tokio::io::AsyncReadExt::read_exact(read, &mut chunk).await.ok()?;
            if size == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..size]);
        }
    } else if length > 0 {
        body = vec![0u8; length];
        tokio::io::AsyncReadExt::read_exact(read, &mut body).await.ok()?;
    }
    // /v1.47/images/json -> /images/json
    let path = match target.strip_prefix("/v") {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest.find('/').map_or(target.clone(), |at| rest[at..].to_string()),
        _ => target,
    };
    Some(Request { method, path, body })
}

fn version_or(route: impl Fn(&Request) -> Reply + Send + Sync + 'static) -> impl Fn(&Request) -> Reply + Send + Sync + 'static {
    move |request| {
        if request.path.starts_with("/version") {
            Reply::ok(r#"{"ApiVersion":"1.47","MinAPIVersion":"1.24","Version":"27.0.0"}"#)
        } else if request.path.starts_with("/_ping") {
            Reply::ok("OK")
        } else {
            route(request)
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cd-image-ops-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
    names.sort();
    names
}

/// A small but real TAR archive, the way `docker save` writes one.
fn archive() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    let manifest = br#"[{"Config":"c.json","RepoTags":["demo:1"],"Layers":[]}]"#;
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, "manifest.json", &manifest[..]).unwrap();
    builder.into_inner().unwrap()
}

fn image(id: &str, tags: &[&str], created: i64) -> String {
    let tags: Vec<String> = tags.iter().map(|t| format!("\"{t}\"")).collect();
    format!(r#"{{"Id":"{id}","ParentId":"","RepoTags":[{}],"RepoDigests":[],"Created":{created},"Size":1000,"SharedSize":200,"Labels":{{}},"Containers":-1}}"#, tags.join(","))
}

#[tokio::test]
async fn a_save_is_written_aside_checked_and_then_renamed() {
    let tar = archive();
    let body = tar.clone();
    let mock = Mock::start(version_or(move |_| Reply::ok(body.clone()))).await;
    let dir = scratch("save");
    let destination = dir.join("demo.tar");
    let progress = Mutex::new(Vec::new());
    let written = mock
        .engine()
        .await
        .images_save(&["demo:1".to_string(), "other:2".to_string()], &destination, &|n| progress.lock().unwrap().push(n))
        .await
        .unwrap();
    assert_eq!(written, tar.len() as u64);
    assert_eq!(std::fs::read(&destination).unwrap(), tar);
    assert_eq!(files_in(&dir), ["demo.tar"], "no temporary file is left");
    assert_eq!(progress.lock().unwrap().last(), Some(&(tar.len() as u64)));
    let call = &mock.calls()[0];
    assert!(call.starts_with("GET /images/get?") && call.contains("names=demo") && call.contains("names=other"), "{call}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_cut_off_save_leaves_neither_a_file_nor_a_damaged_one() {
    let mock = Mock::start(version_or(|_| Reply { status: 200, body: vec![b'x'; 4096], hang_up: true })).await;
    let dir = scratch("cut");
    let destination = dir.join("demo.tar");
    std::fs::write(&destination, b"the earlier archive").unwrap();
    let error = mock.engine().await.images_save(&["demo:1".to_string()], &destination, &|_| {}).await.unwrap_err();
    assert!(!error.to_string().is_empty());
    assert_eq!(std::fs::read(&destination).unwrap(), b"the earlier archive", "an existing file is only replaced by a complete one");
    assert_eq!(files_in(&dir), ["demo.tar"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_save_that_ends_without_a_tar_end_is_refused() {
    let mock = Mock::start(version_or(|_| Reply::ok(vec![b'x'; 4096]))).await;
    let dir = scratch("no-end");
    let error = mock.engine().await.images_save(&["demo:1".to_string()], &dir.join("demo.tar"), &|_| {}).await.unwrap_err();
    assert!(error.to_string().contains("Nothing was saved"), "{error}");
    assert!(files_in(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_engines_refusal_of_a_save_is_reported_in_its_words() {
    let mock = Mock::start(version_or(|_| Reply::status(404, r#"{"message":"No such image: demo:1"}"#))).await;
    let dir = scratch("refused");
    let error = mock.engine().await.images_save(&["demo:1".to_string()], &dir.join("demo.tar"), &|_| {}).await.unwrap_err();
    assert_eq!(error.to_string(), "No such image: demo:1");
    assert!(files_in(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_save_needs_a_file_name_and_never_overwrites_a_folder() {
    let mock = Mock::start(version_or(|_| Reply::ok(archive()))).await;
    let dir = scratch("target");
    let engine = mock.engine().await;
    assert!(engine.images_save(&["demo:1".to_string()], &dir, &|_| {}).await.unwrap_err().to_string().contains("folder"));
    assert!(engine.images_save(&[], &dir.join("x.tar"), &|_| {}).await.is_err());
    assert!(mock.calls().is_empty(), "nothing is asked of the engine");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_load_sends_the_file_and_names_what_the_engine_loaded() {
    let mock = Mock::start(version_or(|request| {
        assert_eq!(request.path, "/images/load?quiet=false");
        Reply::ok("{\"stream\":\"Loaded image: demo:1\\n\"}\r\n{\"stream\":\"Loaded image ID: sha256:abc\\n\"}\r\n")
    }))
    .await;
    let dir = scratch("load");
    let source = dir.join("demo.tar");
    let tar = archive();
    std::fs::write(&source, &tar).unwrap();
    let progress = Mutex::new(Vec::new());
    let loaded = mock.engine().await.images_load(&source, &|sent, total| progress.lock().unwrap().push((sent, total))).await.unwrap();
    assert_eq!(loaded, ["demo:1", "sha256:abc"]);
    let request = &mock.seen()[0];
    assert_eq!(request.body, tar, "the archive goes over byte for byte");
    assert_eq!(progress.lock().unwrap().last(), Some(&(tar.len() as u64, tar.len() as u64)));
    assert_eq!(std::fs::read(&source).unwrap(), tar, "the file is only read");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_load_checks_the_file_before_sending_any_of_it() {
    let mock = Mock::start(version_or(|_| Reply::ok("{}"))).await;
    let dir = scratch("not-archive");
    let engine = mock.engine().await;
    let text = dir.join("notes.txt");
    std::fs::write(&text, "just some text, not an image").unwrap();
    assert!(engine.images_load(&text, &|_, _| {}).await.unwrap_err().to_string().contains("not an image archive"));
    let empty = dir.join("empty.tar");
    std::fs::write(&empty, b"").unwrap();
    assert!(engine.images_load(&empty, &|_, _| {}).await.unwrap_err().to_string().contains("empty"));
    assert!(engine.images_load(&dir, &|_, _| {}).await.unwrap_err().to_string().contains("not a file"));
    assert!(engine.images_load(&dir.join("missing.tar"), &|_, _| {}).await.is_err());
    assert!(mock.calls().is_empty(), "nothing was sent to the engine");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn the_engines_refusal_of_a_load_is_reported_and_an_empty_answer_is_not_success() {
    let dir = scratch("load-fail");
    let source = dir.join("demo.tar");
    std::fs::write(&source, archive()).unwrap();
    let refused = Mock::start(version_or(|_| Reply::ok("{\"errorDetail\":{\"message\":\"unexpected EOF\"},\"error\":\"unexpected EOF\"}\r\n"))).await;
    assert_eq!(refused.engine().await.images_load(&source, &|_, _| {}).await.unwrap_err().to_string(), "unexpected EOF");
    let silent = Mock::start(version_or(|_| Reply::ok(""))).await;
    assert!(silent.engine().await.images_load(&source, &|_, _| {}).await.unwrap_err().to_string().contains("did not load any image"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn archives_are_recognised_by_their_header_or_their_compression() {
    assert!(looks_like_archive(&archive()[..512]).is_ok());
    assert!(looks_like_archive(&[0x1f, 0x8b, 8, 0]).is_ok());
    assert!(looks_like_archive(&[0xfd, b'7', b'z', b'X', b'Z', 0, 0]).is_ok());
    assert!(looks_like_archive(b"BZh91AY").is_ok());
    assert!(looks_like_archive(&[0x28, 0xb5, 0x2f, 0xfd, 0]).is_ok());
    assert!(looks_like_archive(b"MZ\x90\0 an exe").is_err());
    assert!(looks_like_archive(&[0u8; 512]).is_err());
    assert!(looks_like_archive(b"").is_err());
}

#[test]
fn a_load_answer_is_read_for_the_images_it_names() {
    assert_eq!(loaded_images("Loaded image: a:1\nLoaded image ID: sha256:ff\nLoading layer 12/40\n"), ["a:1", "sha256:ff"]);
    assert!(loaded_images("Loading layer").is_empty());
}

fn inspect(id: &str, tags: &[&str]) -> String {
    let tags: Vec<String> = tags.iter().map(|t| format!("\"{t}\"")).collect();
    format!(r#"{{"Id":"{id}","RepoTags":[{}]}}"#, tags.join(","))
}

#[tokio::test]
async fn a_tag_is_added_to_the_image_id_and_the_old_tag_goes_only_when_asked() {
    let mock = Mock::start(version_or(|request| match request.route() {
        ("GET", "/images/sha256:aa/json") => Reply::ok(inspect("sha256:aa", &["nginx:1.27", "nginx:latest"])),
        ("POST", "/images/sha256:aa/tag") => Reply::status(201, ""),
        ("DELETE", "/images/nginx:1.27") => Reply::ok(r#"[{"Untagged":"nginx:1.27"}]"#),
        other => panic!("unexpected {other:?}"),
    }))
    .await;
    let engine = mock.engine().await;
    let kept = engine.image_tag("sha256:aa", "team/web", None).await.unwrap();
    assert_eq!(kept, m::Retagged { tagged: "team/web:latest".into(), removed: None, warning: String::new() });
    let renamed = engine.image_tag("sha256:aa", "localhost:5000/web:v2", Some("nginx:1.27")).await.unwrap();
    assert_eq!(renamed.removed.as_deref(), Some("nginx:1.27"));
    let calls = mock.calls();
    assert!(calls[1].contains("repo=team%2Fweb") || calls[1].contains("repo=team/web"), "{calls:?}");
    assert!(calls[1].contains("tag=latest"));
    assert!(calls[3].contains("repo=localhost%3A5000%2Fweb") || calls[3].contains("repo=localhost:5000/web"), "{calls:?}");
    assert!(calls[3].contains("tag=v2"));
    assert_eq!(calls.iter().filter(|c| c.starts_with("DELETE")).count(), 1, "only the second call removed a tag");
}

#[tokio::test]
async fn a_tag_the_image_already_has_is_refused_and_only_real_tags_are_removed() {
    let mock = Mock::start(version_or(|request| match request.route() {
        ("GET", "/images/sha256:aa/json") => Reply::ok(inspect("sha256:aa", &["nginx:latest"])),
        ("POST", "/images/sha256:aa/tag") => Reply::status(201, ""),
        other => panic!("unexpected {other:?}"),
    }))
    .await;
    let engine = mock.engine().await;
    assert!(engine.image_tag("sha256:aa", "docker.io/library/nginx", None).await.unwrap_err().to_string().contains("already has the tag"));
    assert!(engine.image_tag("sha256:aa", "bad name", None).await.is_err());
    assert!(engine.image_tag("sha256:aa", "app@sha256:abcd", None).await.is_err());
    // An ID is not a tag: removing it by name would delete the image.
    let outcome = engine.image_tag("sha256:aa", "web:1", Some("sha256:aa")).await.unwrap();
    assert_eq!(outcome.removed, None);
    assert!(outcome.warning.contains("not a tag of this image"));
    assert!(mock.calls().iter().all(|c| !c.starts_with("DELETE")));
}

fn prune_route(request: &Request) -> Reply {
    let images = [
        image("sha256:aaa", &["pinned:1"], 600),
        image("sha256:bbb", &["spare:1", "spare:latest"], 500),
        image("sha256:ccc", &["busy:1"], 400),
        image("sha256:ddd", &[], 300),
        image("sha256:eee", &["parent:1"], 200),
        image("sha256:fff", &["broken:1"], 100),
        image("sha256:111", &[], 50),
    ];
    match request.route() {
        ("GET", "/images/json") => Reply::ok(format!("[{}]", images.join(","))),
        ("GET", "/containers/json") => Reply::ok(r#"[{"Id":"c1","Image":"busy:1","ImageID":"sha256:ccc"},{"Id":"c2","Image":"sha256:111","ImageID":"sha256:111"}]"#),
        ("DELETE", "/images/spare:1") => Reply::ok(r#"[{"Untagged":"spare:1"}]"#),
        ("DELETE", "/images/spare:latest") => Reply::ok(r#"[{"Untagged":"spare:latest"},{"Deleted":"sha256:bbb"}]"#),
        ("DELETE", "/images/sha256:ddd") => Reply::ok(r#"[{"Deleted":"sha256:ddd"}]"#),
        ("DELETE", "/images/parent:1") => Reply::status(409, r#"{"message":"image has dependent child images"}"#),
        ("DELETE", "/images/broken:1") => Reply::status(500, r#"{"message":"layer store is read-only"}"#),
        other => panic!("unexpected {other:?}"),
    }
}

fn deletions(mock: &Mock) -> Vec<String> {
    mock.seen().iter().filter(|r| r.method == "DELETE").map(|r| r.path.split('?').next().unwrap_or_default().to_string()).collect()
}

#[tokio::test]
async fn a_prune_never_touches_a_pinned_image_or_one_in_use() {
    let mock = Mock::start(version_or(prune_route)).await;
    let keep = HashSet::from(["sha256:aaa".to_string()]);
    let outcome = mock.engine().await.prune_images_except(true, &keep).await.unwrap();

    let removed = deletions(&mock);
    assert!(mock.seen().iter().filter(|r| r.method == "DELETE").all(|r| r.path.contains("noprune=true")), "an untagged parent may be pinned");
    assert_eq!(removed, ["/images/spare:1", "/images/spare:latest", "/images/sha256:ddd", "/images/parent:1", "/images/broken:1"]);
    assert!(!removed.iter().any(|c| c.contains("pinned:1") || c.contains("sha256:aaa")), "the pinned image is not even asked about");
    assert!(!removed.iter().any(|c| c.contains("busy:1") || c.contains("sha256:111") || c.contains("sha256:ccc")), "images of containers stay");
    assert_eq!(outcome.kept, 1);
    assert_eq!(outcome.deleted, 2, "spare and the untagged image went; the parent was needed");
    assert_eq!(outcome.reclaimed, 2 * 800, "what each removed image owns alone");
    assert!(outcome.estimated);
    assert_eq!(outcome.failed, ["broken:1: layer store is read-only"]);
}

#[tokio::test]
async fn pruning_only_dangling_images_leaves_tagged_ones_and_counts_no_pins_for_them() {
    let mock = Mock::start(version_or(prune_route)).await;
    let keep = HashSet::from(["sha256:aaa".to_string(), "sha256:ddd".to_string()]);
    let outcome = mock.engine().await.prune_images_except(false, &keep).await.unwrap();
    assert!(deletions(&mock).is_empty(), "the only unused untagged image is pinned");
    assert_eq!(outcome, m::ImagePrune { estimated: true, kept: 1, ..Default::default() });

    let outcome = mock.engine().await.prune_images_except(false, &HashSet::new()).await.unwrap();
    assert_eq!(deletions(&mock), ["/images/sha256:ddd"]);
    assert_eq!(outcome.deleted, 1);
}
