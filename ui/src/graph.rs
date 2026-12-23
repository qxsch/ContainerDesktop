use cd_models::{GraphNode, ResourceGraph};
use leptos::prelude::*;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Position {
    x: i32,
    y: i32,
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
    let mut rows = HashMap::<usize, i32>::new();
    nodes
        .into_iter()
        .map(|node| {
            let row = rows.entry(layer(node)).or_default();
            let position = Position {
                x: 24 + layer(node) as i32 * 248,
                y: 24 + *row * 88,
            };
            *row += 1;
            (node.id.clone(), position)
        })
        .collect()
}

fn node_color(state: &str) -> &'static str {
    match state.to_ascii_lowercase().as_str() {
        "running" | "ready" | "published" | "deployed" => "var(--graph-ok)",
        "failed" | "error" | "degraded" | "crashloopbackoff" => "var(--graph-bad)",
        "pending" | "starting" | "internal" => "var(--graph-warn)",
        _ => "var(--graph-node)",
    }
}

#[component]
pub fn ResourceGraphView(graph: ResourceGraph, #[prop(optional)] height: u32) -> impl IntoView {
    let height = if height == 0 { 500 } else { height };
    let positions = positions(&graph);
    let width = graph.nodes.iter().map(layer).max().unwrap_or(0) as i32 * 248 + 268;
    let graph_height = graph
        .nodes
        .iter()
        .map(|node| positions.get(&node.id).map(|p| p.y).unwrap_or(0))
        .max()
        .unwrap_or(0)
        + 112;
    let nodes = graph.nodes.clone();
    let edges = graph.edges.clone();
    view! {
        <div class="resource-graph" style=format!("height:{height}px") role="region" aria-label="Resource topology graph">
            <svg viewBox=format!("0 0 {width} {graph_height}") role="img" aria-label="Resource topology">
                <defs>
                    <marker id="graph-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                        <path d="M0,0 L0,6 L8,3 z" fill="var(--graph-edge)"/>
                    </marker>
                </defs>
                {edges.iter().filter_map(|edge| {
                    let from = positions.get(&edge.source)?;
                    let to = positions.get(&edge.target)?;
                    let (x1, y1) = (from.x + 216, from.y + 28);
                    let (x2, y2) = (to.x, to.y + 28);
                    Some(view! {
                        <g class="graph-edge">
                            <path d=format!("M {x1} {y1} C {} {y1}, {} {y2}, {x2} {y2}", x1 + 20, x2 - 20)
                                fill="none" stroke="var(--graph-edge)" stroke-width="2" marker-end="url(#graph-arrow)"/>
                            {(!edge.label.is_empty()).then(|| view! {
                                <text x={(x1 + x2) / 2} y={(y1 + y2) / 2 - 5} class="graph-edge-label">{edge.label.clone()}</text>
                            })}
                        </g>
                    })
                }).collect_view()}
                {nodes.iter().filter_map(|node| {
                    let point = positions.get(&node.id)?;
                    let color = node_color(&node.state);
                    let title = format!("{} · {} · {}", node.title, node.detail, node.state);
                    Some(view! {
                        <g class="graph-node">
                            <title>{title}</title>
                            <rect x=point.x y=point.y width="216" height="56" rx="10" fill="var(--graph-card)" stroke=color stroke-width="2"/>
                            <text x={point.x + 12} y={point.y + 23} class="graph-title">{node.title.clone()}</text>
                            <text x={point.x + 12} y={point.y + 42} class="graph-detail">{format!("{} · {}", node.kind, node.detail)}</text>
                        </g>
                    })
                }).collect_view()}
            </svg>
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
        let positions = positions(&graph);
        assert!(positions["port:p"].x < positions["container:c"].x);
        assert!(positions["container:c"].x < positions["network:n"].x);
        assert_eq!(positions, positions(&graph));
    }
}
