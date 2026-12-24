use rmcp::model::*;
use serde_json::json;

const MIME: &str = "text/html;profile=mcp-app";
const STATS: &str = "ui://container-desktop/stats.html";
const GRAPH: &str = "ui://container-desktop/dependencies.html";
const PREVIEW: &str = "ui://container-desktop/preview.html";
const VIEWS: &[(&str, &str, &str)] = &[
    (STATS, "Project resource usage", "stats"),
    (GRAPH, "Service dependencies", "graph"),
    (PREVIEW, "Desktop approval preview", "preview"),
];

pub fn extensions() -> ExtensionCapabilities {
    let mut settings = JsonObject::new();
    settings.insert("mimeTypes".into(), json!([MIME]));
    [("io.modelcontextprotocol/apps".into(), settings)].into()
}

pub fn link(tool: Tool) -> Tool {
    let uri = match tool.name.as_ref() {
        "project_stats" => STATS,
        "project_topology" | "project_inspect" => GRAPH,
        "compose_preview"
        | "compose_apply"
        | "container_start"
        | "container_stop"
        | "container_restart"
        | "service_restart"
        | "image_build"
        | "image_pull"
        | "registry_manifest"
        | "sandbox_create"
        | "sandbox_create_from_profile"
        | "verify_run" => PREVIEW,
        _ => return tool,
    };
    let mut meta = Meta::new();
    meta.0.insert("ui".into(), json!({"resourceUri":uri}));
    meta.0.insert("ui/resourceUri".into(), json!(uri));
    tool.with_meta(meta)
}

fn app_meta() -> Meta {
    let mut meta = Meta::new();
    meta.0.insert(
        "ui".into(),
        json!({"csp":{
            "connectDomains":[], "resourceDomains":[], "frameDomains":[], "baseUriDomains":[]
        }}),
    );
    meta
}

pub fn list() -> impl Iterator<Item = Resource> {
    VIEWS.iter().map(|&(uri, name, _)| {
        RawResource::new(uri, name)
            .with_mime_type(MIME)
            .with_meta(app_meta())
            .no_annotation()
    })
}

pub fn read(uri: &str) -> Option<ResourceContents> {
    let &(_, _, mode) = VIEWS.iter().find(|(id, _, _)| *id == uri)?;
    // Only a compile-time view identifier enters the HTML. Data arrives via the host bridge.
    let html = include_str!("view.html").replace("{{view}}", mode);
    Some(
        ResourceContents::text(html, uri)
            .with_mime_type(MIME)
            .with_meta(app_meta()),
    )
}
