use super::*;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpListener;

fn inspect() -> Value {
    json!({
        "Id": "aaaaaaaaaaaa1234", "Name": "/web", "Image": "sha256:01234",
        "State": {"Status":"running", "Running":true},
        "Config": {
            "Image":"nginx", "Hostname":"aaaaaaaaaaaa", "Entrypoint":["/bin/sh","-c"],
            "Cmd":["echo 'hello world'", "", "a\\b"], "Env":["A=x=y"],
            "Healthcheck":{"Test":["CMD","check"]}, "Tty":true, "OpenStdin":false
        },
        "HostConfig": {
            "NetworkMode":"default", "AutoRemove":false, "RestartPolicy":{"Name":"on-failure","MaximumRetryCount":4},
            "PortBindings":{"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"8080"}]},
            "Binds":["/home/data:/data:ro,z"], "CapDrop":["ALL"],
            "DeviceRequests":[{"Driver":"nvidia","Count":-1,"Capabilities":[["gpu"]]}]
        },
        "Mounts": [
            {"Type":"bind","Source":"/home/data","Destination":"/data","RW":false},
            {"Type":"volume","Source":"/var/lib/docker/volumes/abc/_data","Name":"abc","Destination":"/db","RW":true}
        ],
        "NetworkSettings":{"Networks":{"bridge":{}},"Ports":{}}
    })
}

fn edit(r: &bm::ContainerInspectResponse) -> m::ContainerEdit {
    let source = template(r).unwrap();
    let mut config = source.config.clone();
    config.working_dir = "/app".into();
    m::ContainerEdit { source, config, duplicate: false }
}

#[test]
fn edit_preserves_argument_boundaries_and_non_form_settings() {
    let r = serde_json::from_value(inspect()).unwrap();
    let edit = edit(&r);
    edit.changes().unwrap();
    assert_eq!(edit.config.command_args().unwrap(), ["echo 'hello world'", "", "a\\b"]);
    assert_eq!(edit.config.entrypoint_args().unwrap(), ["/bin/sh", "-c"]);
    assert_eq!(edit.config.env[0].value, "x=y");
    assert_eq!(edit.config.ports[0].host_port, 8080);
    let body = body(&r, &edit).unwrap();
    assert_eq!(body.working_dir.as_deref(), Some("/app"));
    assert!(body.hostname.is_none());
    assert_eq!((body.tty, body.open_stdin), (Some(true), Some(false)));
    assert_eq!(body.healthcheck, r.config.unwrap().healthcheck);
    let host = body.host_config.unwrap();
    let previous = r.host_config.unwrap();
    assert_eq!(host.device_requests, previous.device_requests);
    assert_eq!(host.cap_drop, previous.cap_drop);
    assert_eq!(host.restart_policy, previous.restart_policy);
    assert_eq!(host.binds, previous.binds);
    let mounts = host.mounts.unwrap();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].source.as_deref(), Some("abc"));
    assert_eq!(mounts[0].target.as_deref(), Some("/db"));
    assert_eq!(mounts[0].volume_options.as_ref().unwrap().no_copy, Some(true));
}

#[test]
fn gpu_changes_require_replacement_without_losing_other_devices() {
    let mut r: bm::ContainerInspectResponse = serde_json::from_value(inspect()).unwrap();
    let mut change = edit(&r);
    change.config = change.source.config.clone();
    assert_eq!(change.config.gpus.selection, m::GpuSelection::All);
    change.config.gpus.selection = m::GpuSelection::Devices(vec!["1".into()]);
    assert_eq!(change.changes().unwrap().recreate, ["GPU devices"]);
    let devices = body(&r, &change).unwrap().host_config.unwrap().device_requests.unwrap();
    assert_eq!(devices[0].device_ids.as_deref().unwrap(), ["1"]);

    r.host_config.as_mut().unwrap().device_requests.as_mut().unwrap().push(bm::DeviceRequest {
        driver: Some("other".into()),
        ..Default::default()
    });
    let mut custom = edit(&r);
    assert!(custom.source.gpu_locked);
    assert_eq!(body(&r, &custom).unwrap().host_config.unwrap().device_requests, r.host_config.unwrap().device_requests);
    custom.config.gpus = Default::default();
    assert!(custom.changes().unwrap_err().contains("custom device"));
}

#[test]
fn unsupported_replacements_never_fall_back_to_a_partial_clone() {
    let mut raw = inspect();
    raw["NetworkSettings"]["Networks"]["other"] = json!({});
    let mut edit = edit(&serde_json::from_value(raw.clone()).unwrap());
    assert!(edit.changes().unwrap_err().contains("network"));
    edit.config = edit.source.config.clone();
    edit.config.restart.clear();
    assert_eq!(edit.changes().unwrap().live, ["Restart policy"]);
    let update = limits(&bm::HostConfig::default(), &edit.source.config, &edit.config).unwrap();
    assert_eq!(update.restart_policy.unwrap().name, Some(bm::RestartPolicyNameEnum::NO));
    raw["Config"]["Labels"] = json!({"dev.containerdesktop.kube":"k3s"});
    assert!(template(&serde_json::from_value(raw).unwrap()).is_err());
}

/// Local HTTP fixture for the real Bollard transport. Never connects to a user's daemon.
async fn mock(responses: Vec<(&'static str, u16, Value)>) -> (Engine, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let handshake = [("/version", 200, json!({"ApiVersion":"1.49"})), ("/_ping", 200, json!("OK"))];
        for (route, status, response) in handshake.into_iter().chain(responses) {
            let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await.unwrap().unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            socket.read_line(&mut line).await.unwrap();
            assert!(line.contains(route), "expected {route}, got {line}");
            if line.starts_with("DELETE") {
                assert!(!line.contains("v=true"), "must not remove volumes");
            }
            let mut size = 0;
            loop {
                line.clear();
                socket.read_line(&mut line).await.unwrap();
                if line.trim().is_empty() {
                    break;
                }
                if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                    size = n.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; size];
            socket.read_exact(&mut body).await.unwrap();
            let data = match response {
                Value::String(s) => s,
                Value::Null => String::new(),
                v => v.to_string(),
            };
            let http = format!(
                "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
                data.len()
            );
            socket.get_mut().write_all(http.as_bytes()).await.unwrap();
        }
    });
    (Engine::connect("fixture", &endpoint).await.unwrap(), server)
}

#[tokio::test]
async fn failed_start_removes_only_candidate_then_restores_name_and_running_state() {
    let mut candidate = inspect();
    candidate["Id"] = json!("bbbb");
    candidate["Name"] = json!("/staged");
    candidate["State"] = json!({"Status":"created","Running":false});
    let (engine, server) = mock(vec![
        ("/aaaaaaaaaaaa1234/json", 200, inspect()),
        ("/containers/json", 200, json!([])),
        ("/images/nginx/json", 200, json!({"Id":"sha256:01234"})),
        ("/containers/create", 201, json!({"Id":"bbbb","Warnings":[]})),
        ("/bbbb/json", 200, candidate),
        ("/aaaaaaaaaaaa1234/json", 200, inspect()),
        ("/aaaaaaaaaaaa1234/stop", 204, Value::Null),
        ("/aaaaaaaaaaaa1234/rename?name=web-backup-aaaaaaaaaaaa", 204, Value::Null),
        ("/bbbb/rename?name=web", 204, Value::Null),
        ("/bbbb/start", 500, json!({"message":"port is allocated"})),
        ("/containers/bbbb?", 204, Value::Null),
        ("/aaaaaaaaaaaa1234/rename?name=web", 204, Value::Null),
        ("/aaaaaaaaaaaa1234/start", 204, Value::Null),
    ])
    .await;
    let request = edit(&serde_json::from_value(inspect()).unwrap());
    let err = engine.edit_container(&request, |_| {}).await.unwrap_err();
    assert!(err.to_string().contains("port is allocated"), "{err}");
    server.await.unwrap();
}

#[tokio::test]
async fn rename_and_policy_update_never_stop_or_create_a_container() {
    let (engine, server) = mock(vec![
        ("/aaaaaaaaaaaa1234/json", 200, inspect()),
        ("/aaaaaaaaaaaa1234/rename?name=changed", 204, Value::Null),
        ("/aaaaaaaaaaaa1234/update", 200, json!({"Warnings":[]})),
    ])
    .await;
    let mut request = edit(&serde_json::from_value(inspect()).unwrap());
    request.config = request.source.config.clone();
    request.config.name = "changed".into();
    request.config.restart = "always".into();
    let updated = engine.edit_container(&request, |_| {}).await.unwrap();
    assert_eq!(updated.id, request.source.id);
    server.await.unwrap();
}

#[tokio::test]
async fn stopped_replacement_keeps_non_restarting_old_container_without_starting_either() {
    let mut original = inspect();
    original["State"] = json!({"Status":"exited","Running":false});
    let mut candidate = original.clone();
    candidate["Id"] = json!("bbbb");
    candidate["Name"] = json!("/staged");
    candidate["State"] = json!({"Status":"created","Running":false});
    let (engine, server) = mock(vec![
        ("/aaaaaaaaaaaa1234/json", 200, original.clone()),
        ("/containers/json", 200, json!([])),
        ("/images/nginx/json", 200, json!({"Id":"sha256:01234"})),
        ("/containers/create", 201, json!({"Id":"bbbb","Warnings":[]})),
        ("/bbbb/json", 200, candidate),
        ("/aaaaaaaaaaaa1234/json", 200, original.clone()),
        ("/aaaaaaaaaaaa1234/rename?name=web-backup-aaaaaaaaaaaa", 204, Value::Null),
        ("/bbbb/rename?name=web", 204, Value::Null),
        ("/aaaaaaaaaaaa1234/update", 200, json!({"Warnings":[]})),
    ]).await;
    let request = edit(&serde_json::from_value(original).unwrap());
    let result = engine.edit_container(&request, |_| {}).await.unwrap();
    assert_eq!(result.id, "bbbb");
    assert!(!result.started);
    server.await.unwrap();
}

#[tokio::test]
async fn commit_and_export_use_the_selected_engine_and_do_not_overwrite_files() {
    let (engine, server) = mock(vec![
        ("/aaaaaaaaaaaa1234/json", 200, inspect()),
        ("/images/snapshot:latest/json", 404, json!({"message":"not found"})),
        ("/commit?container=aaaaaaaaaaaa1234&repo=snapshot&tag=latest&pause=true", 201, json!({"Id":"sha256:abc"})),
        ("/aaaaaaaaaaaa1234/json", 200, inspect()),
        ("/aaaaaaaaaaaa1234/export", 200, json!("archive bytes")),
        ("/aaaaaaaaaaaa1234/json", 200, inspect()),
        ("/aaaaaaaaaaaa1234/export", 500, json!({"message":"failed"})),
    ])
    .await;
    let id = "aaaaaaaaaaaa1234";
    assert_eq!(engine.commit_container(id, "snapshot").await.unwrap(), "sha256:abc");
    let dir = std::env::temp_dir().join(format!("cd-export-{}", getrandom::u64().unwrap()));
    std::fs::create_dir(&dir).unwrap();
    let existing = dir.join("web-filesystem.tar");
    std::fs::write(&existing, b"existing").unwrap();
    let saved = engine.export_container(id, &dir).await.unwrap();
    assert_eq!(std::fs::read(&saved).unwrap(), b"archive bytes");
    assert_eq!(std::fs::read(&existing).unwrap(), b"existing");
    assert!(engine.export_container(id, &dir).await.is_err());
    std::fs::remove_file(saved).unwrap();
    std::fs::remove_file(existing).unwrap();
    std::fs::remove_dir(dir).unwrap();
    server.await.unwrap();
}
