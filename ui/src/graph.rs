//! Topology graphs: the engine's networks (whole, per network or per container group) and the
//! Kubernetes cluster. Every view fits its box, pans, zooms and lets the user drag nodes around.

use crate::api;
use crate::components::*;
use crate::store::Store;
use cd_models::{
    group_services, ConnDirection, ConnectionRecord, ContainerConnections, ContainerSummary, GraphEdge, GraphNode, PeerKind, ResourceGraph,
};
use leptos::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use wasm_bindgen::JsCast;

const NODE_WIDTH: f64 = 216.0;
const NODE_HEIGHT: f64 = 56.0;
/// Room between two columns for the label of the edge that crosses it, such as an IPv4 address.
const COLUMN_GAP: f64 = 88.0;
#[cfg(test)]
const COLUMN: f64 = NODE_WIDTH + COLUMN_GAP;
const ROW: f64 = 88.0;
/// Vertical room per edge where edges meet the side of a node, so their arrowheads stay apart.
const PORT_GAP: f64 = 16.0;
/// Vertical room per label of the edges that run between the same two nodes.
const LABEL_GAP: f64 = 18.0;
/// The least an edge bends: how far its curve's control points reach out horizontally.
const BEND: f64 = 40.0;
/// How far an edge runs straight where it leaves and enters a node: at least as long as the arrowhead, so the
/// arrowhead lines up with the edge however steep the curve is.
const STRAIGHT: f64 = 16.0;
/// Space kept free around a fitted graph.
const FIT_MARGIN: f64 = 24.0;
const MIN_ZOOM: f64 = 0.1;
const MAX_ZOOM: f64 = 3.0;

#[derive(Debug, Clone, Copy, PartialEq)]
struct Position {
    x: f64,
    y: f64,
}

/// Graph coordinates to screen: `screen = graph * k + (x, y)`.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Viewport {
    x: f64,
    y: f64,
    k: f64,
}

/// How [`ResourceGraphView`] places its nodes.
#[derive(Clone, Copy)]
pub struct GraphLayout {
    /// The column a node goes into, from left to right.
    pub column: fn(&GraphNode) -> usize,
    /// Room between two columns for edge labels.
    pub gap: f64,
    /// Every column is centred on the tallest one, instead of starting at the top.
    pub centered: bool,
    /// Longest edge label shown in full; longer ones are cut, their tooltip has all of it.
    pub label_chars: usize,
}

impl Default for GraphLayout {
    fn default() -> Self {
        Self { column: layer, gap: COLUMN_GAP, centered: false, label_chars: 15 }
    }
}

fn layer(node: &GraphNode) -> usize {
    match node.kind.as_str() {
        "port" => 0,
        "container" => 1,
        "network" => 2,
        "helm_release" | "namespace" => 0,
        "ingress" => 1,
        "service" => 2,
        "workload" => 3,
        "pod" => 4,
        "storage" => 5,
        _ => 2,
    }
}

/// Edges between the same two nodes, whichever way they point.
fn pair(edge: &GraphEdge) -> (&str, &str) {
    if edge.source <= edge.target {
        (&edge.source, &edge.target)
    } else {
        (&edge.target, &edge.source)
    }
}

/// How tall each node is drawn: tall enough that the edges meeting one of its sides keep [`PORT_GAP`] apart. Edges
/// to a node of a column further right meet its right side, the others its left side.
fn heights(graph: &ResourceGraph, arrange: &GraphLayout) -> HashMap<String, f64> {
    let column: HashMap<&str, usize> = graph.nodes.iter().map(|n| (n.id.as_str(), (arrange.column)(n))).collect();
    let mut sides: HashMap<(&str, bool), usize> = HashMap::new();
    for e in graph.edges.iter().filter(|e| e.source != e.target) {
        let (Some(&a), Some(&b)) = (column.get(e.source.as_str()), column.get(e.target.as_str())) else { continue };
        *sides.entry((e.source.as_str(), b >= a)).or_default() += 1;
        *sides.entry((e.target.as_str(), a > b)).or_default() += 1;
    }
    graph
        .nodes
        .iter()
        .map(|n| {
            let busiest = sides.get(&(n.id.as_str(), false)).copied().unwrap_or(0).max(sides.get(&(n.id.as_str(), true)).copied().unwrap_or(0));
            (n.id.clone(), NODE_HEIGHT.max((busiest + 1) as f64 * PORT_GAP))
        })
        .collect()
}

/// Columns by [`GraphLayout::column`], nodes in each by id. Nodes keep room for their height, and nodes with many
/// edges to one other node keep room for those edges' labels.
fn positions(graph: &ResourceGraph, arrange: &GraphLayout) -> HashMap<String, Position> {
    let heights = heights(graph, arrange);
    let mut parallel: HashMap<(&str, &str), usize> = HashMap::new();
    for e in graph.edges.iter().filter(|e| e.source != e.target) {
        *parallel.entry(pair(e)).or_default() += 1;
    }
    let mut lanes: HashMap<&str, usize> = HashMap::new();
    for (&(a, b), &n) in &parallel {
        for id in [a, b] {
            let lane = lanes.entry(id).or_insert(1);
            *lane = (*lane).max(n);
        }
    }
    let mut columns: BTreeMap<usize, Vec<&GraphNode>> = BTreeMap::new();
    for node in &graph.nodes {
        columns.entry((arrange.column)(node)).or_default().push(node);
    }
    let mut out = HashMap::new();
    let mut extents: HashMap<usize, f64> = HashMap::new();
    for (&col, nodes) in columns.iter_mut() {
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        let mut y = 0.0;
        let mut previous: Option<&str> = None;
        for node in nodes.iter() {
            if let Some(prev) = previous {
                let room = heights[prev] + ROW - NODE_HEIGHT;
                let labels = (lanes.get(prev).copied().unwrap_or(1) + lanes.get(node.id.as_str()).copied().unwrap_or(1)) as f64 * LABEL_GAP;
                y += room.max(labels);
            }
            out.insert(node.id.clone(), Position { x: col as f64 * (NODE_WIDTH + arrange.gap), y });
            previous = Some(&node.id);
        }
        extents.insert(col, y + previous.map(|p| heights[p]).unwrap_or(0.0));
    }
    if arrange.centered {
        let tallest = extents.values().copied().fold(0.0, f64::max);
        for node in &graph.nodes {
            let shift = (tallest - extents[&(arrange.column)(node)]) / 2.0;
            if let Some(p) = out.get_mut(&node.id) {
                p.y += shift;
            }
        }
    }
    out
}

/// Shows the whole layout centred in a `width` × `height` box, never enlarged beyond its natural size.
fn fit(layout: &HashMap<String, Position>, heights: &HashMap<String, f64>, width: f64, height: f64) -> Viewport {
    if layout.is_empty() || width <= 0.0 || height <= 0.0 {
        return Viewport { x: FIT_MARGIN, y: FIT_MARGIN, k: 1.0 };
    }
    let (mut min_x, mut min_y, mut max_x, mut max_y) = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for (id, p) in layout {
        min_x = min_x.min(p.x);
        min_y = min_y.min(p.y);
        max_x = max_x.max(p.x + NODE_WIDTH);
        max_y = max_y.max(p.y + heights.get(id).copied().unwrap_or(NODE_HEIGHT));
    }
    let (w, h) = (max_x - min_x, max_y - min_y);
    let k = ((width - 2.0 * FIT_MARGIN) / w).min((height - 2.0 * FIT_MARGIN) / h).clamp(MIN_ZOOM, 1.0);
    Viewport { x: (width - w * k) / 2.0 - min_x * k, y: (height - h * k) / 2.0 - min_y * k, k }
}

/// The curve of an edge and the point for its label.
#[derive(Debug, Clone, PartialEq)]
struct Route {
    path: String,
    label_x: f64,
    label_y: f64,
}

/// Every edge's curve, leaving and entering on the sides of its nodes that face each other. Edges that meet the same
/// side of a node are spread along it, ordered by where they come from so they do not cross. Edges between the same
/// two nodes run in their own lanes through the middle, [`LABEL_GAP`] apart, so their labels do not overlap.
fn routes(graph: &ResourceGraph, layout: &HashMap<String, Position>, heights: &HashMap<String, f64>) -> Vec<Option<Route>> {
    let height = |id: &str| heights.get(id).copied().unwrap_or(NODE_HEIGHT);
    let middle = |id: &str| layout.get(id).map(|p| p.y + height(id) / 2.0).unwrap_or_default();
    let drawn = |e: &GraphEdge| e.source != e.target && layout.contains_key(&e.source) && layout.contains_key(&e.target);
    let forward = |e: &GraphEdge| layout[&e.target].x >= layout[&e.source].x;

    let mut sides: HashMap<(&str, bool), Vec<(f64, usize)>> = HashMap::new();
    for (i, e) in graph.edges.iter().enumerate().filter(|(_, e)| drawn(e)) {
        let f = forward(e);
        sides.entry((e.source.as_str(), f)).or_default().push((middle(&e.target), i));
        sides.entry((e.target.as_str(), !f)).or_default().push((middle(&e.source), i));
    }
    // The y where each edge leaves its source and enters its target.
    let mut ends: HashMap<(usize, bool), f64> = HashMap::new();
    for ((node, _), mut list) in sides {
        list.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        let (top, k) = (layout[node].y, list.len() as f64 + 1.0);
        for (j, &(_, i)) in list.iter().enumerate() {
            ends.insert((i, graph.edges[i].source == node), top + height(node) * (j as f64 + 1.0) / k);
        }
    }
    let mut groups: HashMap<(&str, &str), Vec<usize>> = HashMap::new();
    for (i, e) in graph.edges.iter().enumerate().filter(|(_, e)| drawn(e)) {
        groups.entry(pair(e)).or_default().push(i);
    }
    let mut out = vec![None; graph.edges.len()];
    for members in groups.values() {
        let mids: Vec<f64> = members.iter().map(|&i| (ends[&(i, true)] + ends[&(i, false)]) / 2.0).collect();
        let base = mids.iter().sum::<f64>() / mids.len() as f64;
        for (rank, &i) in members.iter().enumerate() {
            let e = &graph.edges[i];
            let (from, to) = (layout[&e.source], layout[&e.target]);
            let (x1, x2, dir) = if forward(e) { (from.x + NODE_WIDTH, to.x, 1.0) } else { (from.x, to.x + NODE_WIDTH, -1.0) };
            let (y1, y2) = (ends[&(i, true)], ends[&(i, false)]);
            // Straight where the edge meets its nodes, so neighbouring edges stay apart and the arrowhead sits in
            // line with the edge.
            let (sx, ex) = (x1 + dir * STRAIGHT, x2 - dir * STRAIGHT);
            let middle_x = (x1 + x2) / 2.0;
            let (path, label_y) = if members.len() == 1 {
                let bend = dir * BEND.max((ex - sx).abs() / 2.0);
                (format!("M {x1} {y1} L {sx} {y1} C {} {y1}, {} {y2}, {ex} {y2} L {x2} {y2}", sx + bend, ex - bend), mids[0])
            } else {
                // Its own lane through the middle, level where the label is.
                let lane = base + (rank as f64 - (members.len() - 1) as f64 / 2.0) * LABEL_GAP;
                let (b1, b2) = (dir * BEND.max((middle_x - sx).abs() / 2.0), dir * BEND.max((ex - middle_x).abs() / 2.0));
                (
                    format!(
                        "M {x1} {y1} L {sx} {y1} C {} {y1}, {} {lane}, {middle_x} {lane} C {} {lane}, {} {y2}, {ex} {y2} L {x2} {y2}",
                        sx + b1,
                        middle_x - b1,
                        middle_x + b2,
                        ex - b2
                    ),
                    lane,
                )
            };
            out[i] = Some(Route { path, label_x: middle_x, label_y: label_y - 5.0 });
        }
    }
    out
}

/// Keeps `edges` and every node they touch, plus the `seeds` even when nothing connects them.
fn subgraph(graph: &ResourceGraph, seeds: &HashSet<String>, keep: impl Fn(&GraphEdge) -> bool) -> ResourceGraph {
    let edges: Vec<_> = graph.edges.iter().filter(|e| keep(e)).cloned().collect();
    let ids: HashSet<&str> = edges.iter().flat_map(|e| [e.source.as_str(), e.target.as_str()]).chain(seeds.iter().map(String::as_str)).collect();
    ResourceGraph {
        nodes: graph.nodes.iter().filter(|n| ids.contains(n.id.as_str())).cloned().collect(),
        edges,
        warnings: graph.warnings.clone(),
    }
}

/// The containers `ids`, the ports they publish and the networks they are attached to.
pub fn containers_view(graph: &ResourceGraph, ids: &[String]) -> ResourceGraph {
    let nodes: HashSet<String> = ids.iter().map(|id| format!("container:{id}")).filter(|id| graph.nodes.iter().any(|n| &n.id == id)).collect();
    subgraph(graph, &nodes, |e| nodes.contains(&e.source) || nodes.contains(&e.target))
}

/// One network, every container attached to it and the ports those containers publish.
pub fn network_view(graph: &ResourceGraph, network_id: &str) -> ResourceGraph {
    let network = format!("network:{network_id}");
    let attached: HashSet<&str> = graph.edges.iter().filter(|e| e.target == network).map(|e| e.source.as_str()).collect();
    let seeds: HashSet<String> = graph.nodes.iter().filter(|n| n.id == network).map(|n| n.id.clone()).collect();
    subgraph(graph, &seeds, |e| e.target == network || attached.contains(e.target.as_str()))
}

/// Most peers a connection graph shows; the lists below it name every one.
pub const MAX_PEERS: usize = 24;

/// Peers that connected to the container go left, the container in the middle, peers it connected to right. A peer
/// with connections both ways stays left.
fn connection_column(node: &GraphNode) -> usize {
    match node.id.split(':').next() {
        Some("in") => 0,
        Some("self") => 1,
        _ => 2,
    }
}

/// Places [`connection_graph`]s: the container centred and wide gaps for labels like `{smtp, smtps, submission}`.
pub fn connection_layout() -> GraphLayout {
    GraphLayout { column: connection_column, gap: 170.0, centered: true, label_chars: 28 }
}

/// What a peer is called in the graph and the lists.
pub fn peer_title(r: &ConnectionRecord) -> String {
    match r.peer_kind {
        PeerKind::Container => r.peer.clone(),
        PeerKind::Host => "Docker host".to_string(),
        PeerKind::Local => "this container".to_string(),
        PeerKind::External => r.remote_ip.clone(),
    }
}

fn peer_key(r: &ConnectionRecord) -> String {
    match r.peer_kind {
        PeerKind::Container => format!("container:{}", r.peer),
        PeerKind::Host => "host".to_string(),
        _ => format!("address:{}", r.remote_ip),
    }
}

/// The container `me` and its peers, with one edge per direction, peer and group of related protocols (see
/// [`group_services`]), so many protocols between two containers become several labelled edges. Edges with a
/// connection open now are solid, edges seen only earlier are dashed (kinds `conn-open` and `conn-seen`). Connections within the
/// container are left out, and only the [`MAX_PEERS`] busiest peers are shown; the second value says how many more
/// there are.
pub fn connection_graph(conns: &ContainerConnections, me: &ContainerSummary, containers: &[ContainerSummary]) -> (ResourceGraph, usize) {
    struct Peer {
        kind: PeerKind,
        title: String,
        ips: Vec<String>,
        incoming: bool,
        open: u32,
        last: i64,
    }
    let shown = || conns.connections.iter().filter(|r| r.peer_kind != PeerKind::Local);
    let mut peers: HashMap<String, Peer> = HashMap::new();
    for r in shown() {
        let p = peers.entry(peer_key(r)).or_insert_with(|| Peer { kind: r.peer_kind, title: peer_title(r), ips: Vec::new(), incoming: false, open: 0, last: 0 });
        if !p.ips.contains(&r.remote_ip) {
            p.ips.push(r.remote_ip.clone());
        }
        p.incoming |= r.direction == ConnDirection::Incoming;
        p.open += r.open;
        p.last = p.last.max(r.last_seen_ms);
    }
    let mut ranked: Vec<(String, Peer)> = peers.into_iter().collect();
    ranked.sort_by(|a, b| (b.1.open > 0).cmp(&(a.1.open > 0)).then(b.1.last.cmp(&a.1.last)).then(a.0.cmp(&b.0)));
    let hidden = ranked.len().saturating_sub(MAX_PEERS);
    ranked.truncate(MAX_PEERS);
    // By key, so the graph only changes when its peers do.
    ranked.sort_by(|a, b| a.0.cmp(&b.0));

    let me_id = format!("self:{}", me.id);
    let mut graph = ResourceGraph::default();
    graph.nodes.push(GraphNode { id: me_id.clone(), kind: "container".into(), title: me.name.clone(), detail: me.image.clone(), state: me.state.clone() });
    let mut node_of: HashMap<String, String> = HashMap::new();
    for (key, p) in &ranked {
        let id = format!("{}:{key}", if p.incoming { "in" } else { "out" });
        let (kind, detail, state) = match p.kind {
            PeerKind::Container => match containers.iter().find(|c| c.name == p.title) {
                Some(c) => ("container", c.image.clone(), c.state.clone()),
                None => ("container", p.ips.join(", "), "removed".to_string()),
            },
            PeerKind::Host => ("host", p.ips.join(", "), String::new()),
            _ => ("address", "external".to_string(), String::new()),
        };
        graph.nodes.push(GraphNode { id: id.clone(), kind: kind.into(), title: p.title.clone(), detail, state });
        node_of.insert(key.clone(), id);
    }
    let mut flows: BTreeMap<(String, ConnDirection), Vec<&ConnectionRecord>> = BTreeMap::new();
    for r in shown() {
        if let Some(node) = node_of.get(&peer_key(r)) {
            flows.entry((node.clone(), r.direction)).or_default().push(r);
        }
    }
    for ((node, direction), records) in flows {
        let ports: Vec<u16> = records.iter().map(|r| r.service_port()).collect();
        for group in group_services(&ports) {
            let open = records.iter().any(|r| r.open > 0 && group.ports.contains(&r.service_port()));
            let (source, target) = match direction {
                ConnDirection::Incoming => (node.clone(), me_id.clone()),
                ConnDirection::Outgoing => (me_id.clone(), node.clone()),
            };
            graph.edges.push(GraphEdge { source, target, label: group.label, kind: if open { "conn-open" } else { "conn-seen" }.into() });
        }
    }
    (graph, hidden)
}

/// The engine's network topology, reloaded with the page data while the caller is shown.
pub fn load_network_topology(store: Store) -> RwSignal<Option<Result<ResourceGraph, String>>> {
    let topology = RwSignal::new(None);
    Effect::new(move |_| {
        store.refresh_tick.track();
        leptos::task::spawn_local(async move {
            let result = api::network_topology().await;
            // Only replace on change, so a refresh does not disturb a graph the user is looking at.
            if topology.try_with_untracked(|current| current.as_ref() != Some(&result)).unwrap_or(false) {
                topology.try_set(Some(result));
            }
        });
    });
    topology
}

/// Shortens `text` to `max` characters; the node's tooltip still has all of it.
fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut short: String = text.chars().take(max - 1).collect();
    short.push('…');
    short
}

fn node_color(state: &str) -> &'static str {
    match state.to_ascii_lowercase().as_str() {
        "running" | "ready" | "published" | "deployed" => "var(--graph-ok)",
        "failed" | "error" | "degraded" | "crashloopbackoff" => "var(--graph-bad)",
        "pending" | "starting" | "internal" => "var(--graph-warn)",
        _ => "var(--graph-node)",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    Loading,
    Failed,
    Empty,
    Graph,
}

/// A topology with its loading, error and empty states. The graph itself stays mounted while the data
/// changes, so a refresh keeps the user's zoom and the nodes they moved.
#[component]
pub fn TopologyView(
    graph: Memo<Option<Result<ResourceGraph, String>>>,
    #[prop(optional, into)] focus: Option<String>,
    #[prop(optional)] height: u32,
    #[prop(optional)] arrange: GraphLayout,
    empty_title: &'static str,
    empty_text: &'static str,
) -> impl IntoView {
    let shown = Memo::new(move |_| {
        graph.with(|g| match g {
            None => Shown::Loading,
            Some(Err(_)) => Shown::Failed,
            Some(Ok(g)) if g.edges.is_empty() => Shown::Empty,
            Some(Ok(_)) => Shown::Graph,
        })
    });
    let current = Memo::new(move |_| graph.with(|g| g.as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default()));
    move || match shown.get() {
        Shown::Loading => skeleton_rows(4).into_any(),
        Shown::Failed => empty_state("alert", "Topology unavailable", graph.with_untracked(|g| g.as_ref().and_then(|r| r.as_ref().err()).cloned().unwrap_or_default())).into_any(),
        Shown::Empty => empty_state("network", empty_title, empty_text).into_any(),
        Shown::Graph => view! { <ResourceGraphView graph=current height=height focus=focus.clone() arrange=arrange/> }.into_any(),
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Hover {
    Node(String),
    Edge(usize),
}

enum Drag {
    Pan { from: (f64, f64), start: Viewport },
    Node { id: String, from: (f64, f64), start: Position },
}

/// Draws `graph` fitted into its box. Scrolling zooms around the pointer, dragging the background pans and
/// dragging a node moves it until the view is reset; nothing is stored. Hovering a node or an edge draws
/// the edges involved bold and on top. `focus` is the id of a node to emphasise, such as the container
/// whose topology is shown. `arrange` places the nodes ([`GraphLayout::default`] when not given).
#[component]
pub fn ResourceGraphView(
    #[prop(into)] graph: Signal<ResourceGraph>,
    #[prop(optional)] height: u32,
    #[prop(default = None)] focus: Option<String>,
    #[prop(optional)] arrange: GraphLayout,
) -> impl IntoView {
    use wasm_bindgen::closure::Closure;
    let height = if height == 0 { 500 } else { height };
    let layout = RwSignal::new(graph.with_untracked(|g| positions(g, &arrange)));
    let node_heights = Memo::new(move |_| graph.with(|g| heights(g, &arrange)));
    let curves = Memo::new(move |_| graph.with(|g| layout.with(|l| node_heights.with(|h| routes(g, l, h)))));
    let moved = RwSignal::new(false);
    let viewport = RwSignal::new(Viewport { x: FIT_MARGIN, y: FIT_MARGIN, k: 1.0 });
    // Fitted until the user pans or zooms; then it stays where they put it.
    let auto_fit = RwSignal::new(true);
    let size = RwSignal::new((0.0, 0.0));
    let hover = RwSignal::new(None::<Hover>);
    let dragged = RwSignal::new(None::<String>);
    let panning = RwSignal::new(false);
    let drag = StoredValue::new(None::<Drag>);
    let wrap = NodeRef::<leptos::html::Div>::new();

    let refit = move || {
        let (w, h) = size.get_untracked();
        viewport.set(layout.with_untracked(|l| node_heights.with_untracked(|hs| fit(l, hs, w, h))));
    };

    // New data keeps the nodes the user moved where they are; new nodes get their default place.
    Effect::new(move |previous: Option<()>| {
        let defaults = graph.with(|g| positions(g, &arrange));
        if previous.is_some() {
            layout.update(|l| {
                l.retain(|id, _| defaults.contains_key(id));
                for (id, p) in defaults {
                    l.entry(id).or_insert(p);
                }
            });
        }
        if auto_fit.get_untracked() {
            refit();
        }
    });

    let observer = StoredValue::new_local(None::<(web_sys::ResizeObserver, Closure<dyn FnMut()>)>);
    Effect::new(move |_| {
        let Some(el) = wrap.get() else { return };
        if observer.with_value(Option::is_some) {
            return;
        }
        let target = el.clone();
        let on_resize = Closure::<dyn FnMut()>::new(move || {
            let now = (target.client_width() as f64, target.client_height() as f64);
            if size.try_get_untracked().is_some_and(|s| s != now) {
                size.try_set(now);
            }
        });
        if let Ok(ro) = web_sys::ResizeObserver::new(on_resize.as_ref().unchecked_ref()) {
            ro.observe(&el);
            observer.set_value(Some((ro, on_resize)));
        }
        size.set((el.client_width() as f64, el.client_height() as f64));
    });
    on_cleanup(move || {
        observer.try_update_value(|o| {
            if let Some((ro, _)) = o.take() {
                ro.disconnect();
            }
        });
    });
    Effect::new(move |_| {
        size.track();
        if auto_fit.get_untracked() {
            refit();
        }
    });

    let zoom_at = move |factor: f64, px: f64, py: f64| {
        auto_fit.set(false);
        viewport.update(|v| {
            let k = (v.k * factor).clamp(MIN_ZOOM, MAX_ZOOM);
            let f = k / v.k;
            v.x = px - (px - v.x) * f;
            v.y = py - (py - v.y) * f;
            v.k = k;
        });
    };
    let zoom_center = move |factor: f64| {
        let (w, h) = size.get_untracked();
        zoom_at(factor, w / 2.0, h / 2.0);
    };
    let on_wheel = move |ev: web_sys::WheelEvent| {
        ev.prevent_default();
        let Some(el) = wrap.get_untracked() else { return };
        let rect = el.get_bounding_client_rect();
        zoom_at((-ev.delta_y() * 0.0015).exp(), ev.client_x() as f64 - rect.left(), ev.client_y() as f64 - rect.top());
    };
    let on_down = move |ev: web_sys::PointerEvent| {
        if ev.button() != 0 {
            return;
        }
        let from = (ev.client_x() as f64, ev.client_y() as f64);
        let node = ev
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok())
            .and_then(|t| t.closest("[data-node]").ok().flatten())
            .and_then(|n| n.get_attribute("data-node"));
        let state = match node {
            Some(id) => {
                let Some(start) = layout.with_untracked(|l| l.get(&id).copied()) else { return };
                dragged.set(Some(id.clone()));
                Drag::Node { id, from, start }
            }
            None => {
                panning.set(true);
                Drag::Pan { from, start: viewport.get_untracked() }
            }
        };
        drag.set_value(Some(state));
        if let Some(el) = ev.current_target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()) {
            let _ = el.set_pointer_capture(ev.pointer_id());
        }
        ev.prevent_default();
    };
    let on_move = move |ev: web_sys::PointerEvent| {
        let (cx, cy) = (ev.client_x() as f64, ev.client_y() as f64);
        drag.with_value(|d| match d {
            Some(Drag::Pan { from, start }) => {
                auto_fit.set(false);
                viewport.set(Viewport { x: start.x + cx - from.0, y: start.y + cy - from.1, k: start.k });
            }
            Some(Drag::Node { id, from, start }) => {
                let k = viewport.get_untracked().k;
                layout.update(|l| {
                    l.insert(id.clone(), Position { x: start.x + (cx - from.0) / k, y: start.y + (cy - from.1) / k });
                });
                moved.set(true);
            }
            None => {}
        });
    };
    let on_up = move |_: web_sys::PointerEvent| {
        drag.set_value(None);
        dragged.set(None);
        panning.set(false);
    };

    // The edges to draw bold and on top: those of the hovered (or dragged) node, or the hovered edge.
    let hot = Memo::new(move |_| {
        let active = dragged.get().map(Hover::Node).or_else(|| hover.get());
        graph.with(|g| match active {
            Some(Hover::Node(id)) => g.edges.iter().enumerate().filter(|(_, e)| e.source == id || e.target == id).map(|(i, _)| i).collect::<Vec<_>>(),
            Some(Hover::Edge(i)) if i < g.edges.len() => vec![i],
            _ => Vec::new(),
        })
    });
    let linked = Memo::new(move |_| {
        let hot = hot.get();
        graph.with(|g| hot.iter().filter_map(|&i| g.edges.get(i)).flat_map(|e| [e.source.clone(), e.target.clone()]).collect::<HashSet<_>>())
    });

    let edge_view = move |i: usize, edge: GraphEdge, on_top: bool| {
        let route = move || curves.with(|r| r.get(i).cloned().flatten());
        let (path, label_x, label_y) = (route.clone(), route.clone(), route.clone());
        let marker = if on_top { "url(#graph-arrow-hot)" } else { "url(#graph-arrow)" };
        let class = if edge.kind.is_empty() { "graph-edge".to_string() } else { format!("graph-edge {}", edge.kind) };
        view! {
            <g class=class on:pointerenter=move |_| hover.set(Some(Hover::Edge(i))) on:pointerleave=move |_| hover.set(None)>
                {(!edge.label.is_empty()).then(|| view! { <title>{edge.label.clone()}</title> })}
                {(!on_top).then(|| {
                    let hit = route.clone();
                    view! { <path class="graph-edge-hit" d=move || hit().map(|r| r.path).unwrap_or_default()/> }
                })}
                <path class="graph-edge-line" d=move || path().map(|r| r.path).unwrap_or_default() fill="none" stroke="var(--graph-edge)" stroke-width="2" marker-end=marker/>
                {(!edge.label.is_empty()).then(|| view! {
                    <text class="graph-edge-label" x=move || label_x().map(|r| r.label_x).unwrap_or_default() y=move || label_y().map(|r| r.label_y).unwrap_or_default()>{clip(&edge.label, arrange.label_chars)}</text>
                })}
            </g>
        }
    };

    let base = move || {
        let g = graph.get();
        let sizes = node_heights.get();
        let focus = focus.clone();
        view! {
            <g class="graph-edges">{g.edges.iter().cloned().enumerate().map(|(i, e)| edge_view(i, e, false)).collect_view()}</g>
            <g class="graph-nodes">
                {g.nodes.iter().map(|node| {
                    let id = node.id.clone();
                    let (at, cls) = (id.clone(), id.clone());
                    let focused = focus.as_deref() == Some(id.as_str());
                    let title = format!("{} · {} · {}", node.title, node.detail, node.state);
                    let class = move || {
                        let mut class = String::from("graph-node");
                        if focused { class.push_str(" focus"); }
                        if linked.with(|l| l.contains(&cls)) { class.push_str(" linked"); }
                        if dragged.with(|d| d.as_deref() == Some(cls.as_str())) { class.push_str(" dragging"); }
                        class
                    };
                    let enter = id.clone();
                    let node_height = sizes.get(&id).copied().unwrap_or(NODE_HEIGHT);
                    view! {
                        <g class=class data-node=id.clone()
                            transform=move || layout.with(|l| l.get(&at).map(|p| format!("translate({} {})", p.x, p.y)).unwrap_or_default())
                            on:pointerenter=move |_| hover.set(Some(Hover::Node(enter.clone())))
                            on:pointerleave=move |_| hover.set(None)>
                            <title>{title}</title>
                            <rect width=NODE_WIDTH height=node_height rx="10" fill="var(--graph-card)" stroke=node_color(&node.state) stroke-width="2"/>
                            <text x="12" y=23.0 + (node_height - NODE_HEIGHT) / 2.0 class="graph-title">{clip(&node.title, 26)}</text>
                            <text x="12" y=42.0 + (node_height - NODE_HEIGHT) / 2.0 class="graph-detail">{clip(&format!("{} · {}", node.kind, node.detail), 32)}</text>
                        </g>
                    }
                }).collect_view()}
            </g>
        }
    };
    let on_top = move || {
        let edges = graph.with(|g| hot.get().into_iter().filter_map(|i| g.edges.get(i).cloned().map(|e| (i, e))).collect::<Vec<_>>());
        edges.into_iter().map(|(i, e)| edge_view(i, e, true)).collect_view()
    };

    view! {
        <div class="resource-graph" node_ref=wrap style=format!("height:{height}px") role="region" aria-label="Resource topology graph">
            <svg class:panning=move || panning.get() role="img" aria-label="Resource topology"
                on:wheel=on_wheel on:pointerdown=on_down on:pointermove=on_move on:pointerup=on_up on:pointercancel=on_up
                on:dblclick=move |ev| {
                    let on_node = ev.target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()).and_then(|t| t.closest("[data-node]").ok().flatten()).is_some();
                    if !on_node {
                        auto_fit.set(true);
                        refit();
                    }
                }>
                <defs>
                    // Sized in graph units rather than by stroke width, so the highlighted arrowhead grows only a
                    // little with its thicker line. The tip reaches just past the end, onto the node's border.
                    <marker id="graph-arrow" markerUnits="userSpaceOnUse" markerWidth="16" markerHeight="12" refX="14" refY="6" orient="auto">
                        <path d="M0,0 L0,12 L16,6 z" fill="var(--graph-edge)"/>
                    </marker>
                    <marker id="graph-arrow-hot" markerUnits="userSpaceOnUse" markerWidth="20" markerHeight="15" refX="17.5" refY="7.5" orient="auto">
                        <path d="M0,0 L0,15 L20,7.5 z" fill="var(--accent)"/>
                    </marker>
                </defs>
                <g transform=move || viewport.with(|v| format!("translate({} {}) scale({})", v.x, v.y, v.k))>
                    {base}
                    <g class="graph-edges-hot">{on_top}</g>
                </g>
            </svg>
            <div class="graph-toolbar">
                <button class="btn ghost icon-only sm" title="Zoom in" on:click=move |_| zoom_center(1.25)><Icon name="plus" size=15/></button>
                <button class="btn ghost icon-only sm" title="Zoom out" on:click=move |_| zoom_center(0.8)><Icon name="minus" size=15/></button>
                <button class="btn ghost icon-only sm" title="Fit to view (or double-click the background)" on:click=move |_| { auto_fit.set(true); refit(); }><Icon name="fit" size=15/></button>
                {move || moved.get().then(|| view! {
                    <button class="btn ghost icon-only sm" title="Reset layout" on:click=move |_| {
                        layout.set(graph.with_untracked(|g| positions(g, &arrange)));
                        moved.set(false);
                        auto_fit.set(true);
                        refit();
                    }><Icon name="refresh" size=15/></button>
                })}
            </div>
            <span class="graph-hint">"Scroll to zoom · drag to pan · drag nodes to rearrange"</span>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cd_models::{GraphEdge, GraphNode};

    #[test]
    fn graph_positions_are_stable_and_layered_by_relationship_type() {
        let graph = ResourceGraph {
            nodes: vec![
                GraphNode {
                    id: "network:n".into(),
                    kind: "network".into(),
                    ..Default::default()
                },
                GraphNode {
                    id: "container:c".into(),
                    kind: "container".into(),
                    ..Default::default()
                },
                GraphNode {
                    id: "port:p".into(),
                    kind: "port".into(),
                    ..Default::default()
                },
            ],
            edges: vec![GraphEdge {
                source: "port:p".into(),
                target: "container:c".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let layout = positions(&graph, &GraphLayout::default());
        assert!(layout["port:p"].x < layout["container:c"].x);
        assert!(layout["container:c"].x < layout["network:n"].x);
        assert_eq!(layout, positions(&graph, &GraphLayout::default()));
    }

    fn node(id: &str) -> GraphNode {
        GraphNode { id: id.into(), kind: id.split(':').next().unwrap().into(), ..Default::default() }
    }

    fn edge(source: &str, target: &str) -> GraphEdge {
        GraphEdge { source: source.into(), target: target.into(), ..Default::default() }
    }

    /// Two compose services on their project network, one of them also on a shared network with a
    /// stranger, and the stranger alone on another network.
    fn sample() -> ResourceGraph {
        ResourceGraph {
            nodes: ["port:web", "container:web", "container:db", "container:other", "network:app", "network:shared", "network:lonely"].map(node).to_vec(),
            edges: vec![
                edge("port:web", "container:web"),
                edge("container:web", "network:app"),
                edge("container:db", "network:app"),
                edge("container:web", "network:shared"),
                edge("container:other", "network:shared"),
                edge("container:other", "network:lonely"),
            ],
            ..Default::default()
        }
    }

    fn ids(graph: &ResourceGraph) -> Vec<&str> {
        let mut ids: Vec<_> = graph.nodes.iter().map(|n| n.id.as_str()).collect();
        ids.sort();
        ids
    }

    #[test]
    fn fit_shrinks_large_graphs_and_centres_small_ones_without_enlarging() {
        let layout: HashMap<String, Position> = [("a", 0.0, 0.0), ("b", 2.0 * COLUMN, 10.0 * ROW)].into_iter().map(|(id, x, y)| (id.to_string(), Position { x, y })).collect();
        let (w, h) = (2.0 * COLUMN + NODE_WIDTH, 10.0 * ROW + NODE_HEIGHT);
        let v = fit(&layout, &HashMap::new(), 400.0, 300.0);
        assert!(v.k < 1.0);
        assert!(w * v.k <= 400.0 - 2.0 * FIT_MARGIN + 1e-9 && h * v.k <= 300.0 - 2.0 * FIT_MARGIN + 1e-9);
        assert!((v.x + w * v.k / 2.0 - 200.0).abs() < 1e-9 && (v.y + h * v.k / 2.0 - 150.0).abs() < 1e-9);

        let v = fit(&layout, &HashMap::new(), 4000.0, 3000.0);
        assert_eq!(v.k, 1.0);
        assert!((v.x + w / 2.0 - 2000.0).abs() < 1e-9 && (v.y + h / 2.0 - 1500.0).abs() < 1e-9);
    }

    /// Where a route starts and ends: `(y1, y2)`.
    fn ends(route: &Route) -> (f64, f64) {
        let numbers: Vec<f64> = route.path.split(|c: char| c == ' ' || c == ',').filter_map(|t| t.parse().ok()).collect();
        (numbers[1], numbers[numbers.len() - 1])
    }

    fn connection(direction: ConnDirection, port: u16, peer: &str, open: u32) -> ConnectionRecord {
        let (local_port, remote_port) = match direction {
            ConnDirection::Incoming => (port, 0),
            ConnDirection::Outgoing => (0, port),
        };
        let peer_kind = match peer {
            "" => PeerKind::External,
            "host" => PeerKind::Host,
            "lo" => PeerKind::Local,
            _ => PeerKind::Container,
        };
        ConnectionRecord { direction, local_port, remote_port, remote_ip: format!("10.0.0.{}", peer.len()), peer_kind, peer: peer.into(), open, ..Default::default() }
    }

    #[test]
    fn many_edges_between_two_nodes_fan_out_and_meet_their_nodes_apart() {
        let mut graph = connection_graph(
            &ContainerConnections {
                connections: [22, 21, 80, 443, 5432].into_iter().map(|p| connection(ConnDirection::Outgoing, p, "db", 1)).collect(),
                ..Default::default()
            },
            &ContainerSummary { id: "a".into(), name: "a".into(), ..Default::default() },
            &[],
        )
        .0;
        // A second peer below, so edges to both share the container's side.
        graph.nodes.push(GraphNode { id: "out:zz".into(), ..Default::default() });
        graph.edges.push(GraphEdge { source: "self:a".into(), target: "out:zz".into(), label: "redis".into(), ..Default::default() });
        let arrange = connection_layout();
        let sizes = heights(&graph, &arrange);
        let layout = positions(&graph, &arrange);
        let all = routes(&graph, &layout, &sizes);
        let to_db: Vec<&Route> = graph.edges.iter().zip(&all).filter(|(e, _)| e.target == "out:container:db").map(|(_, r)| r.as_ref().unwrap()).collect();
        assert_eq!(to_db.len(), 4, "ftp, ssh, {{http, https}} and pgsql");

        let mut labels: Vec<f64> = to_db.iter().map(|r| r.label_y).collect();
        labels.sort_by(f64::total_cmp);
        assert!(labels.windows(2).all(|w| w[1] - w[0] >= LABEL_GAP - 1e-9), "labels overlap: {labels:?}");

        // Every edge leaves the container and enters its peers at a different height, inside the node.
        let mut starts: Vec<f64> = all.iter().map(|r| ends(r.as_ref().unwrap()).0).collect();
        starts.sort_by(f64::total_cmp);
        assert!(starts.windows(2).all(|w| w[1] - w[0] >= PORT_GAP - 1e-9), "arrows overlap: {starts:?}");
        let me = layout["self:a"].y;
        assert!(starts.iter().all(|&y| y > me && y < me + sizes["self:a"]));
        let mut arrivals: Vec<f64> = to_db.iter().map(|r| ends(r).1).collect();
        arrivals.sort_by(f64::total_cmp);
        assert!(arrivals.windows(2).all(|w| w[1] - w[0] >= PORT_GAP - 1e-9), "arrows overlap: {arrivals:?}");
        // Edges to the lower peer start below the ones to the upper peer, so they do not cross.
        let redis = ends(all.last().unwrap().as_ref().unwrap()).0;
        assert!(to_db.iter().all(|r| ends(r).0 < redis));
        // Every edge enters its target straight, so the arrowhead lines up with it.
        for route in all.iter().flatten() {
            let n: Vec<f64> = route.path.split(|c: char| c == ' ' || c == ',').filter_map(|t| t.parse().ok()).collect();
            let [ex, ey, x2, y2] = n[n.len() - 4..] else { unreachable!() };
            assert!(ey == y2 && (x2 - ex).abs() >= STRAIGHT, "{}", route.path);
        }
    }

    #[test]
    fn connection_graphs_put_callers_left_and_callees_right() {
        let conns = ContainerConnections {
            connections: vec![
                connection(ConnDirection::Incoming, 80, "host", 1),
                connection(ConnDirection::Incoming, 443, "host", 0),
                connection(ConnDirection::Outgoing, 5432, "db", 2),
                connection(ConnDirection::Outgoing, 9999, "", 0),
                connection(ConnDirection::Outgoing, 8080, "lo", 1),
            ],
            ..Default::default()
        };
        let me = ContainerSummary { id: "web".into(), name: "web".into(), state: "running".into(), ..Default::default() };
        let db = ContainerSummary { id: "db".into(), name: "db".into(), image: "postgres:16".into(), state: "running".into(), ..Default::default() };
        let (graph, hidden) = connection_graph(&conns, &me, &[me.clone(), db]);
        assert_eq!(hidden, 0);
        assert_eq!(ids(&graph), ["in:host", "out:address:10.0.0.0", "out:container:db", "self:web"]);
        assert_eq!(graph.nodes.iter().find(|n| n.id == "out:container:db").unwrap().detail, "postgres:16");
        let edges: Vec<(&str, &str, &str, &str)> = graph.edges.iter().map(|e| (e.source.as_str(), e.target.as_str(), e.label.as_str(), e.kind.as_str())).collect();
        assert!(edges.contains(&("in:host", "self:web", "{http, https}", "conn-open")));
        assert!(edges.contains(&("self:web", "out:container:db", "pgsql", "conn-open")));
        assert!(edges.contains(&("self:web", "out:address:10.0.0.0", "9999", "conn-seen")));
        assert_eq!(edges.len(), 3, "connections within the container are left out");
        let columns: Vec<usize> = ["in:host", "self:web", "out:container:db"].iter().map(|id| connection_column(graph.nodes.iter().find(|n| n.id == *id).unwrap())).collect();
        assert_eq!(columns, [0, 1, 2]);

        let many = ContainerConnections {
            connections: (0..MAX_PEERS + 3).map(|i| connection(ConnDirection::Outgoing, 443, &format!("peer{i}"), 0)).collect(),
            ..Default::default()
        };
        let (graph, hidden) = connection_graph(&many, &me, &[]);
        assert_eq!((graph.nodes.len(), hidden), (MAX_PEERS + 1, 3));
    }

    #[test]
    fn container_view_keeps_what_the_group_touches() {
        let view = containers_view(&sample(), &["web".into(), "db".into()]);
        assert_eq!(ids(&view), ["container:db", "container:web", "network:app", "network:shared", "port:web"]);
        assert_eq!(view.edges.len(), 4);
        // A group member that is on no network (stopped) is simply absent.
        assert!(containers_view(&sample(), &["gone".into()]).nodes.is_empty());
    }

    #[test]
    fn network_view_keeps_attached_containers_and_their_ports_only() {
        let view = network_view(&sample(), "shared");
        assert_eq!(ids(&view), ["container:other", "container:web", "network:shared", "port:web"]);
        assert_eq!(view.edges.len(), 3);
        let empty = network_view(&ResourceGraph { nodes: vec![node("network:idle")], ..Default::default() }, "idle");
        assert_eq!(ids(&empty), ["network:idle"]);
    }
}
