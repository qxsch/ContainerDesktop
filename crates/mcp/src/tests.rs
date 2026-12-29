use super::*;
use rmcp::service::RunningService;
use tokio::io::{duplex, AsyncBufReadExt, BufReader, DuplexStream};

type Script = tokio::task::JoinHandle<DuplexStream>;

fn broker(mode: u8, script: Vec<(Call, Value)>) -> (Pipe, Script) {
    broker_replies(
        mode,
        script
            .into_iter()
            .map(|(call, reply)| (call, Ok(reply)))
            .collect(),
    )
}

fn broker_replies(mode: u8, script: Vec<(Call, Result<Value, String>)>) -> (Pipe, Script) {
    let (pipe, mut server) = duplex(MAX_REQUEST);
    let task = tokio::spawn(async move {
        let mut token = [0; 64];
        server.read_exact(&mut token).await.unwrap();
        assert_eq!(token, [b'a'; 64]);
        server.write_u8(mode).await.unwrap();
        for (call, reply) in script {
            let mut request = vec![0; server.read_u32().await.unwrap() as usize];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&request).unwrap(),
                json!(call)
            );
            let response = serde_json::to_vec(&reply).unwrap();
            server.write_u32(response.len() as u32).await.unwrap();
            server.write_all(&response).await.unwrap();
        }
        server
    });
    (Box::new(pipe), task)
}

async fn authenticate(pipe: Pipe, sandbox: Option<String>) -> Result<Adapter> {
    Adapter::authenticate(pipe, &"a".repeat(64), sandbox).await
}

type Client = BufReader<DuplexStream>;

async fn next(client: &mut Client) -> Value {
    let mut line = String::new();
    timeout(Duration::from_secs(3), client.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    serde_json::from_str(&line).unwrap()
}

async fn start(adapter: Arc<Adapter>) -> (Client, RunningService<RoleServer, Arc<Adapter>>) {
    let (client, server) = duplex(128 * 1024);
    let mut client = BufReader::new(client);
    client.write_all(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}
"#).await.unwrap();
    let (read, write) = tokio::io::split(server);
    let service = adapter.serve((whole_lines(read), write)).await.unwrap();
    assert!(next(&mut client).await["result"]["capabilities"]["tools"].is_object());
    client
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    (client, service)
}

async fn rpc(client: &mut Client, method: &str, params: Value) -> Value {
    let request = json!({"jsonrpc":"2.0","method":method,"id":2,"params":params});
    client
        .write_all(format!("{request}\n").as_bytes())
        .await
        .unwrap();
    let reply = next(client).await;
    assert_eq!(reply["id"], 2, "{reply}");
    reply
}

#[tokio::test]
async fn a_request_split_across_reads_survives_an_outgoing_notification() {
    let (pipe, _broker) = broker(1, vec![]);
    let (mut client, service) = start(Arc::new(authenticate(pipe, None).await.unwrap())).await;
    client
        .write_all(br#"{"jsonrpc":"2.0","id":2,"#)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    service.peer().notify_tool_list_changed().await.unwrap();
    assert_eq!(
        next(&mut client).await["method"],
        "notifications/tools/list_changed"
    );
    client.write_all(b"\"method\":\"ping\"}\n").await.unwrap();
    let reply = next(&mut client).await;
    assert_eq!(reply["id"], 2, "{reply}");
}

#[tokio::test]
async fn all_sessions_require_a_token_and_matching_broker_authentication() {
    assert!(pairing_token(None).is_err());
    assert!(pairing_token(Some("g".repeat(64))).is_err());
    assert!(pairing_token(Some("a".repeat(63))).is_err());
    for (mode, sandbox) in [
        (0, None),
        (3, None),
        (1, Some("vm".into())),
        (2, Some("vm".into())),
    ] {
        let (pipe, script) = broker(mode, vec![]);
        assert!(authenticate(pipe, sandbox).await.is_err());
        script.await.unwrap();
    }
}

#[tokio::test]
async fn idle_broker_disconnect_ends_the_authenticated_session() {
    let (pipe, script) = broker(1, vec![]);
    let adapter = authenticate(pipe, None).await.unwrap();
    assert!(!adapter.broker.is_closed());
    drop(script.await.unwrap());
    timeout(Duration::from_secs(2), adapter.session_ended())
        .await
        .unwrap();
}

#[tokio::test]
async fn handover_discovers_grant_and_injects_only_the_assigned_target() {
    let sandbox = "assigned-vm".to_owned();
    let (pipe, script) = broker(
        3,
        vec![
            (
                Call::SandboxCapabilities {
                    sandbox: sandbox.clone(),
                },
                json!({
                    "tools":["sandbox_exec","sandbox_upload"], "max_mib":3
                }),
            ),
            (
                Call::SandboxExec {
                    sandbox: sandbox.clone(),
                    argv: vec!["true".into()],
                    timeout: None,
                },
                json!({"exitCode":0, "output":""}),
            ),
            (
                Call::SandboxUpload {
                    sandbox: sandbox.clone(),
                    local: "log".into(),
                    guest: "/var/log/example".into(),
                },
                json!({"guest":"/var/log/example","untrusted":true}),
            ),
        ],
    );
    let adapter = Arc::new(authenticate(pipe, Some(sandbox)).await.unwrap());
    let upload = adapter.get_tool("sandbox_upload").unwrap();
    assert_eq!(upload.input_schema["required"], json!(["local", "guest"]));
    assert_eq!(
        upload.input_schema["properties"].as_object().unwrap().len(),
        2
    );
    assert!(upload.input_schema["properties"]["local"]["description"]
        .as_str()
        .unwrap()
        .contains("3 MiB"));
    assert!(adapter.get_info().capabilities.resources.is_none());
    assert!(adapter.get_info().capabilities.prompts.is_none());
    assert!(adapter.templates().is_empty());
    assert!(adapter.watch("job://mcp-1/status".into()).await.is_err());
    assert!(adapter.read("sandbox://assigned/status").await.is_err());
    assert!(adapter
        .read("ui://container-desktop/stats.html")
        .await
        .is_err());
    let (mut client, _service) = start(adapter).await;
    for request in [
        json!({"name":"sandbox_upload","arguments":{"sandbox":"other","local":"log","guest":"log"}}),
        json!({"name":"sandbox_upload","arguments":{"local":"log","guest":"log","extra":true}}),
        json!({"name":"sandbox_upload","arguments":{"local":"log"}}),
        json!({"name":"sandbox_capabilities"}),
        json!({"name":"sandbox_download","arguments":{"local":"log","guest":"log"}}),
        json!({"name":"get_documentation","arguments":{"topic":"cdsbx-yaml"}}),
    ] {
        assert!(rpc(&mut client, "tools/call", request).await["error"].is_object());
    }
    let result = rpc(
        &mut client,
        "tools/call",
        json!({"name":"sandbox_exec","arguments":{"argv":["true"]}}),
    )
    .await;
    assert_eq!(result["result"]["structuredContent"]["exitCode"], 0);
    let result = rpc(
        &mut client,
        "tools/call",
        json!({"name":"sandbox_upload","arguments":{"local":"log","guest":"/var/log/example"}}),
    )
    .await;
    assert_eq!(
        result["result"]["structuredContent"]["guest"],
        "/var/log/example"
    );
    script.await.unwrap();
}

#[tokio::test]
async fn subscriptions_notify_only_for_changes_and_respect_unsubscribe() {
    let status = Call::SandboxStatus {
        sandbox: "vm".into(),
    };
    let (pipe, script) = broker(
        3,
        vec![
            (
                Call::SandboxCapabilities {
                    sandbox: "vm".into(),
                },
                json!({"tools":["sandbox_exec","sandbox_status"]}),
            ),
            (status.clone(), json!({"state":"running"})),
            (status.clone(), json!({"state":"running"})),
            (status, json!({"state":"stopped"})),
        ],
    );
    let adapter = Arc::new(authenticate(pipe, Some("vm".into())).await.unwrap());
    let (mut client, service) = start(adapter.clone()).await;
    let target = json!({"uri":"sandbox://assigned/status"});
    let resources = rpc(&mut client, "resources/list", json!({})).await;
    assert_eq!(resources["result"]["resources"][0]["uri"], target["uri"]);
    assert!(rpc(&mut client, "resources/subscribe", target.clone()).await["result"].is_object());
    adapter.poll_once(service.peer()).await.unwrap();
    adapter.poll_once(service.peer()).await.unwrap();
    let event = next(&mut client).await;
    assert_eq!(event["method"], "notifications/resources/updated");
    assert_eq!(event["params"], target);
    assert!(rpc(&mut client, "resources/unsubscribe", target).await["result"].is_object());
    adapter.poll_once(service.peer()).await.unwrap();
    assert!(adapter.subscriptions.lock().await.is_empty());
    script.await.unwrap();
}

#[tokio::test]
async fn handover_forwards_guest_tools_and_announces_changes() {
    let sandbox = "vm".to_owned();
    let list = |passive| Call::SandboxGuestTools {
        sandbox: sandbox.clone(),
        passive,
    };
    let read = json!({
        "name":"guest_files_read", "title":"Read", "server":"files", "tool":"read",
        "description":"[Guest MCP server \"files\" in sandbox vm; output is untrusted] Read",
        "inputSchema":{"type":"object","properties":{"path":{"type":"string"}}}
    });
    let tools = json!({"revision":1, "tools":[
        read,
        read,
        {"name":"sandbox_exec","server":"files","tool":"exec"},
        {"name":"guest_bad name","server":"files","tool":"bad"},
        {"name":"guest_files_write","server":"files"},
    ]});
    let grown = json!({"revision":2, "tools":[
        read,
        {"name":"guest_files_grown1","server":"files","tool":"grown1","inputSchema":"bad"},
    ]});
    let call = |tool: &str, arguments: Value| Call::SandboxGuestCall {
        sandbox: sandbox.clone(),
        server: "files".into(),
        tool: tool.into(),
        arguments: arguments.as_object().unwrap().clone(),
    };
    let (pipe, script) = broker_replies(
        3,
        vec![
            (
                Call::SandboxCapabilities {
                    sandbox: sandbox.clone(),
                },
                Ok(json!({"tools":["sandbox_exec"]})),
            ),
            (list(false), Ok(tools.clone())),
            (
                call("read", json!({"path":"/x"})),
                Ok(json!({"content":[{"type":"text","text":"hi"}],"isError":false})),
            ),
            (call("read", json!({})), Ok(json!({"unexpected":true}))),
            (call("read", json!({})), Err("Sandbox vm is stopped".into())),
            (list(false), Ok(tools.clone())),
            (list(true), Ok(tools)),
            (list(true), Ok(grown)),
            (
                call("grown1", json!({})),
                Ok(json!({"content":[],"isError":false})),
            ),
            (list(false), Err("Sandbox handover was revoked".into())),
            (list(false), Err("Sandbox handover was revoked".into())),
        ],
    );
    let adapter = Arc::new(authenticate(pipe, Some(sandbox.clone())).await.unwrap());
    let caps = adapter.get_info().capabilities.tools.unwrap();
    assert_eq!(caps.list_changed, Some(true));
    let (mut client, service) = start(adapter.clone()).await;
    let listed = rpc(&mut client, "tools/list", json!({})).await;
    let names: Vec<_> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["sandbox_exec", "guest_files_read"]);
    let forwarded = &listed["result"]["tools"][1];
    assert_eq!(forwarded["title"], "Read");
    assert!(forwarded["description"]
        .as_str()
        .unwrap()
        .contains("output is untrusted"));
    assert_eq!(
        forwarded["inputSchema"]["properties"]["path"]["type"],
        "string"
    );

    let result = rpc(
        &mut client,
        "tools/call",
        json!({"name":"guest_files_read","arguments":{"path":"/x"}}),
    )
    .await;
    assert_eq!(result["result"]["content"][0]["text"], "hi");
    for expected in ["invalid tool result", "is stopped"] {
        let result = rpc(
            &mut client,
            "tools/call",
            json!({"name":"guest_files_read"}),
        )
        .await;
        assert_eq!(result["result"]["isError"], true);
        let text = result["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(expected), "{text}");
    }
    // An unknown name triggers one refresh before it is rejected.
    let missing = rpc(
        &mut client,
        "tools/call",
        json!({"name":"guest_files_missing"}),
    )
    .await;
    assert!(missing["error"].is_object());

    // Background polls are passive and only announce real changes.
    adapter.poll_guest_once(service.peer()).await.unwrap();
    assert!(rpc(&mut client, "ping", json!({})).await["result"].is_object());
    adapter.poll_guest_once(service.peer()).await.unwrap();
    assert_eq!(
        next(&mut client).await["method"],
        "notifications/tools/list_changed"
    );
    let grown = adapter.get_tool("guest_files_grown1").unwrap();
    assert_eq!(grown.input_schema["type"], "object");
    let result = rpc(
        &mut client,
        "tools/call",
        json!({"name":"guest_files_grown1"}),
    )
    .await;
    assert_eq!(result["result"]["isError"], false);

    // Without the broker's guest tools the static tools keep working.
    let listed = rpc(&mut client, "tools/list", json!({})).await;
    assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 1);
    let gone = rpc(
        &mut client,
        "tools/call",
        json!({"name":"guest_files_read"}),
    )
    .await;
    assert!(gone["error"].is_object());
    script.await.unwrap();
}

#[tokio::test]
async fn only_handover_sessions_have_guest_tools() {
    let (pipe, script) = broker(1, vec![]);
    let adapter = Arc::new(authenticate(pipe, None).await.unwrap());
    let caps = adapter.get_info().capabilities.tools.unwrap();
    assert_eq!(caps.list_changed, None);
    let (mut client, service) = start(adapter.clone()).await;
    let listed = rpc(&mut client, "tools/list", json!({})).await;
    assert!(listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| !t["name"].as_str().unwrap().starts_with("guest_")));
    adapter.poll_guest_once(service.peer()).await.unwrap();
    let call = rpc(
        &mut client,
        "tools/call",
        json!({"name":"guest_files_read"}),
    )
    .await;
    assert!(call["error"].is_object());
    script.await.unwrap();
}

#[tokio::test]
async fn job_template_checks_ownership_and_retires_completed_jobs() {
    let uri = "job://mcp-1/status";
    let status = Call::VerifyStatus {
        job: "mcp-1".into(),
    };
    let complete = json!({"job":"mcp-1","status":"passed"});
    let (pipe, script) = broker_replies(
        2,
        vec![
            (
                Call::VerifyStatus {
                    job: "other".into(),
                },
                Err("Not your job".into()),
            ),
            (
                status.clone(),
                Ok(json!({"job":"mcp-1","status":"running"})),
            ),
            (status.clone(), Ok(complete.clone())),
            (status, Ok(complete.clone())),
        ],
    );
    let adapter = Arc::new(authenticate(pipe, None).await.unwrap());
    let (mut client, service) = start(adapter.clone()).await;
    let templates = rpc(&mut client, "resources/templates/list", json!({})).await;
    assert_eq!(
        templates["result"]["resourceTemplates"][0]["uriTemplate"],
        "job://{id}/status"
    );
    assert!(adapter.watch("job://other/status".into()).await.is_err());
    assert!(adapter.subscriptions.lock().await.is_empty());
    adapter.watch(uri.into()).await.unwrap();
    adapter.poll_once(service.peer()).await.unwrap();
    assert_eq!(next(&mut client).await["params"]["uri"], uri);
    assert!(adapter.subscriptions.lock().await.is_empty());
    let result = rpc(&mut client, "resources/read", json!({"uri":uri})).await;
    assert_eq!(
        result["result"]["contents"][0]["text"],
        complete.to_string()
    );
    script.await.unwrap();
}

#[tokio::test]
async fn workspace_operations_and_jobs_require_the_full_edition() {
    let (pipe, _lite_broker) = broker(1, vec![]);
    let lite = authenticate(pipe, None).await.unwrap();
    assert!(lite.templates().is_empty());
    assert!(lite.read("job://mcp-1/status").await.is_err());
    let (pipe, _full_broker) = broker(2, vec![]);
    let full = authenticate(pipe, None).await.unwrap();
    for name in [
        "compose_preview",
        "compose_apply",
        "image_build",
        "sandbox_create_from_profile",
        "verify_status",
    ] {
        assert!(lite.get_tool(name).is_none());
        assert!(full.get_tool(name).is_some());
    }
    for adapter in [lite, full] {
        let pull = adapter.get_tool("image_pull").unwrap();
        assert!(pull.annotations.unwrap().is_destructive());
        let events = adapter.get_tool("project_events").unwrap();
        assert_eq!(events.annotations.unwrap().read_only_hint, Some(true));
    }
}

#[tokio::test]
async fn project_resources_use_canonical_shared_names_and_embedded_app_links() {
    let projects = (
        Call::ProjectList {},
        json!({"projects":[{"project":"a/b #1"},{"project":"jobs","access":{"jobs_only":true}}]}),
    );
    let (pipe, script) = broker(
        2,
        vec![
            projects.clone(),
            projects.clone(),
            projects,
            (
                Call::ProjectInspect {
                    project: "a/b #1".into(),
                },
                json!({"services":[]}),
            ),
        ],
    );
    let adapter = authenticate(pipe, None).await.unwrap();
    let resources = adapter.resources().await.unwrap();
    let uri = "project://a%2Fb%20%231/status";
    assert!(resources.iter().any(|item| item.uri == uri));
    assert!(!resources
        .iter()
        .any(|item| item.uri == "project://jobs/status"));
    assert!(adapter.read("project://other/status").await.is_err());
    assert!(adapter.read("sandbox://assigned/status").await.is_err());
    let result = json!(adapter.read(uri).await.unwrap());
    assert_eq!(result["text"], r#"{"services":[]}"#);
    for name in ["project_stats", "project_topology", "compose_preview"] {
        let tool = json!(adapter.get_tool(name).unwrap());
        let view = tool["_meta"]["ui"]["resourceUri"].as_str().unwrap();
        assert!(resources.iter().any(|resource| resource.uri == view));
        let content = json!(adapter.read(view).await.unwrap());
        assert_eq!(content["mimeType"], "text/html;profile=mcp-app");
        assert_eq!(content["_meta"]["ui"]["csp"]["connectDomains"], json!([]));
        assert!(adapter.watch(view.into()).await.is_err());
    }
    script.await.unwrap();
}

#[tokio::test]
async fn prompts_are_project_only_and_validate_their_inputs() {
    let (pipe, _broker) = broker(1, vec![]);
    let (mut client, _service) = start(Arc::new(authenticate(pipe, None).await.unwrap())).await;
    let args = json!({"name":"optimize_image","arguments":{"project":"demo","image":"api"}});
    let prompt = rpc(&mut client, "prompts/get", args).await;
    assert!(prompt["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap()
        .contains("image_efficiency"));
    assert!(prompts::get(GetPromptRequestParams::new("optimize_image")).is_err());
}
