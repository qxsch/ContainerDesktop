//! Topology graphs: the engine's networks (whole, per network or per container group) and the
//! Kubernetes cluster. Every view fits its box, pans, zooms and lets the user drag nodes around.

use crate::api;
use crate::components::*;
use crate::store::Store;
use cd_models::{GraphEdge, GraphNode, ResourceGraph};
use leptos::prelude::*;
use std::collections::{HashMap, HashSet};
use wasm_bindgen::JsCast;

const NODE_WIDTH: f64 = 216.0;
const NODE_HEIGHT: f64 = 56.0;
/// Room between two columns for the label of the edge that crosses it, such as an IPv4 address.
const COLUMN: f64 = NODE_WIDTH + 88.0;
const ROW: f64 = 88.0;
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

fn positions(graph: &ResourceGraph) -> HashMap<String, Position> {
    let mut nodes: Vec<_> = graph.nodes.iter().collect();
    nodes.sort_by(|a, b| (layer(a), &a.id).cmp(&(layer(b), &b.id)));
    let mut rows = HashMap::<usize, f64>::new();
    nodes
        .into_iter()
        .map(|node| {
            let row = rows.entry(layer(node)).or_default();
            let position = Position { x: layer(node) as f64 * COLUMN, y: *row * ROW };
            *row += 1.0;
            (node.id.clone(), position)
        })
        .collect()
}

/// Shows the whole layout centred in a `width` × `height` box, never enlarged beyond its natural size.
fn fit(layout: &HashMap<String, Position>, width: f64, height: f64) -> Viewport {
    if layout.is_empty() || width <= 0.0 || height <= 0.0 {
        return Viewport { x: FIT_MARGIN, y: FIT_MARGIN, k: 1.0 };
    }
    let (mut min_x, mut min_y, mut max_x, mut max_y) = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for p in layout.values() {
        min_x = min_x.min(p.x);
        min_y = min_y.min(p.y);
        max_x = max_x.max(p.x + NODE_WIDTH);
        max_y = max_y.max(p.y + NODE_HEIGHT);
    }
    let (w, h) = (max_x - min_x, max_y - min_y);
    let k = ((width - 2.0 * FIT_MARGIN) / w).min((height - 2.0 * FIT_MARGIN) / h).clamp(MIN_ZOOM, 1.0);
    Viewport { x: (width - w * k) / 2.0 - min_x * k, y: (height - h * k) / 2.0 - min_y * k, k }
}

/// The curve from `from` to `to`, leaving and entering on the sides that face each other, and the
/// point for its label.
fn edge_path(from: Position, to: Position) -> (String, f64, f64) {
    let (x1, x2, bend) = if to.x >= from.x { (from.x + NODE_WIDTH, to.x, 40.0) } else { (from.x, to.x + NODE_WIDTH, -40.0) };
    let (y1, y2) = (from.y + NODE_HEIGHT / 2.0, to.y + NODE_HEIGHT / 2.0);
    (format!("M {x1} {y1} C {} {y1}, {} {y2}, {x2} {y2}", x1 + bend, x2 - bend), (x1 + x2) / 2.0, (y1 + y2) / 2.0 - 5.0)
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
        Shown::Graph => view! { <ResourceGraphView graph=current height=height focus=focus.clone()/> }.into_any(),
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
/// whose topology is shown.
#[component]
pub fn ResourceGraphView(#[prop(into)] graph: Signal<ResourceGraph>, #[prop(optional)] height: u32, #[prop(default = None)] focus: Option<String>) -> impl IntoView {
    use wasm_bindgen::closure::Closure;
    let height = if height == 0 { 500 } else { height };
    let layout = RwSignal::new(graph.with_untracked(positions));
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
        viewport.set(layout.with_untracked(|l| fit(l, w, h)));
    };

    // New data keeps the nodes the user moved where they are; new nodes get their default place.
    Effect::new(move |previous: Option<()>| {
        let defaults = graph.with(positions);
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
        let (source, target) = (edge.source.clone(), edge.target.clone());
        let geometry = move || layout.with(|l| Some(edge_path(*l.get(&source)?, *l.get(&target)?)));
        let path = geometry.clone();
        let (label_x, label_y) = (geometry.clone(), geometry.clone());
        let marker = if on_top { "url(#graph-arrow-hot)" } else { "url(#graph-arrow)" };
        view! {
            <g class="graph-edge" on:pointerenter=move |_| hover.set(Some(Hover::Edge(i))) on:pointerleave=move |_| hover.set(None)>
                {(!on_top).then(|| {
                    let hit = geometry.clone();
                    view! { <path class="graph-edge-hit" d=move || hit().map(|g| g.0).unwrap_or_default()/> }
                })}
                <path class="graph-edge-line" d=move || path().map(|g| g.0).unwrap_or_default() fill="none" stroke="var(--graph-edge)" stroke-width="2" marker-end=marker/>
                {(!edge.label.is_empty()).then(|| view! {
                    <text class="graph-edge-label" x=move || label_x().map(|g| g.1).unwrap_or_default() y=move || label_y().map(|g| g.2).unwrap_or_default()>{clip(&edge.label, 15)}</text>
                })}
            </g>
        }
    };

    let base = move || {
        let g = graph.get();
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
                    view! {
                        <g class=class data-node=id.clone()
                            transform=move || layout.with(|l| l.get(&at).map(|p| format!("translate({} {})", p.x, p.y)).unwrap_or_default())
                            on:pointerenter=move |_| hover.set(Some(Hover::Node(enter.clone())))
                            on:pointerleave=move |_| hover.set(None)>
                            <title>{title}</title>
                            <rect width=NODE_WIDTH height=NODE_HEIGHT rx="10" fill="var(--graph-card)" stroke=node_color(&node.state) stroke-width="2"/>
                            <text x="12" y="23" class="graph-title">{clip(&node.title, 26)}</text>
                            <text x="12" y="42" class="graph-detail">{clip(&format!("{} · {}", node.kind, node.detail), 32)}</text>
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
                    <marker id="graph-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                        <path d="M0,0 L0,6 L8,3 z" fill="var(--graph-edge)"/>
                    </marker>
                    <marker id="graph-arrow-hot" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                        <path d="M0,0 L0,6 L8,3 z" fill="var(--accent)"/>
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
                        layout.set(graph.with_untracked(positions));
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
        let layout = positions(&graph);
        assert!(layout["port:p"].x < layout["container:c"].x);
        assert!(layout["container:c"].x < layout["network:n"].x);
        assert_eq!(layout, positions(&graph));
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
        let v = fit(&layout, 400.0, 300.0);
        assert!(v.k < 1.0);
        assert!(w * v.k <= 400.0 - 2.0 * FIT_MARGIN + 1e-9 && h * v.k <= 300.0 - 2.0 * FIT_MARGIN + 1e-9);
        assert!((v.x + w * v.k / 2.0 - 200.0).abs() < 1e-9 && (v.y + h * v.k / 2.0 - 150.0).abs() < 1e-9);

        let v = fit(&layout, 4000.0, 3000.0);
        assert_eq!(v.k, 1.0);
        assert!((v.x + w / 2.0 - 2000.0).abs() < 1e-9 && (v.y + h / 2.0 - 1500.0).abs() < 1e-9);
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
