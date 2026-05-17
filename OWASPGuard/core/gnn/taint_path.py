"""
GNN Taint Path Reconstruction
==============================

Walks backwards from a tainted sink node along DATA_FLOW / RETURN_FLOW
edges to find the highest-taint path back to a source node.

Returns an ordered list of node dicts:
  [source_node, ..., intermediate_nodes, ..., sink_node]

Each dict in the path:
  node_id, token, node_type, line, taint_score, is_source, is_sink
"""
from __future__ import annotations

import logging
from typing import Optional

import networkx as nx

log = logging.getLogger(__name__)

FLOW_TYPES = {"DATA_FLOW", "RETURN_FLOW"}


def reconstruct_taint_path(
    graph: nx.DiGraph,
    sink_node: int,
    taint_threshold: float = 0.05,
) -> Optional[list[dict]]:
    """
    Walk backwards from *sink_node* along taint-carrying edges to find the
    highest-taint path to a source node.

    Returns a list of node attribute dicts ordered source→...→sink,
    or None if no source is reachable.
    """
    visited: set[int] = set()

    def _backtrack(node: int, path: list[int]) -> Optional[list[int]]:
        if node in visited:
            return None
        visited.add(node)

        if graph.nodes[node].get("is_source"):
            return [node] + path

        # Predecessors connected via taint-carrying edges
        preds = [
            u for u in graph.predecessors(node)
            if graph[u][node].get("type") in FLOW_TYPES
            and graph.nodes[u].get("taint", 0.0) >= taint_threshold
        ]

        # Follow highest-taint predecessor first (greedy best path)
        preds.sort(key=lambda u: graph.nodes[u].get("taint", 0.0), reverse=True)

        for pred in preds:
            result = _backtrack(pred, [node] + path)
            if result is not None:
                return result

        return None

    full_path = _backtrack(sink_node, [])
    if full_path is None:
        return None

    # Convert node ids → serialisable dicts for the API / frontend
    return [
        {
            "node_id":    n,
            "token":      graph.nodes[n].get("token", ""),
            "node_type":  graph.nodes[n].get("node_type", "UNKNOWN"),
            "line":       graph.nodes[n].get("line", 0),
            "taint_score": round(graph.nodes[n].get("taint", 0.0), 3),
            "is_source":  graph.nodes[n].get("is_source", False),
            "is_sink":    graph.nodes[n].get("is_sink", False),
            "is_sanitizer": graph.nodes[n].get("is_sanitizer", False),
        }
        for n in full_path
    ]


def nearest_sanitizer_distance(graph: nx.DiGraph, sink_node: int) -> int:
    """
    BFS backwards from *sink_node* to find the nearest sanitizer node.
    Returns hop-count, or 99 if no sanitizer is upstream.
    """
    visited: set[int] = set()
    queue: list[tuple[int, int]] = [(sink_node, 0)]

    while queue:
        node, dist = queue.pop(0)
        if node in visited:
            continue
        visited.add(node)

        if graph.nodes[node].get("is_sanitizer"):
            return dist

        for pred in graph.predecessors(node):
            if graph[pred][node].get("type") in FLOW_TYPES:
                queue.append((pred, dist + 1))

    return 99
