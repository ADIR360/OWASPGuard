"""
GNN Message Passing — Taint Propagation Engine
===============================================

Implements k-hop taint propagation over a Code Property Graph.
Uses a deterministic "message passing" algorithm inspired by GraphSAGE:

  h[v]_{t+1} = max(h[v]_t,
                   max(h[u]_t * DECAY for u → v if edge type in FLOW_TYPES)
              )

Sanitizer nodes zero out outgoing taint on DATA_FLOW / RETURN_FLOW edges.
After k iterations, any sink node with taint > 0 is a vulnerability candidate.
"""
from __future__ import annotations

import logging
from typing import Literal

import networkx as nx

log = logging.getLogger(__name__)

# Edge types that carry taint
FLOW_TYPES = {"DATA_FLOW", "RETURN_FLOW"}

# Taint decay per hop — keeps long paths lower-confidence
TAINT_DECAY = 0.90

# Number of message-passing iterations
DEFAULT_HOPS = 3


def propagate_taint(graph: nx.DiGraph, k: int = DEFAULT_HOPS) -> dict[int, float]:
    """
    Run k rounds of taint propagation on *graph*.

    Returns a dict {node_id: taint_score ∈ [0,1]}.
    Mutates graph.nodes[n]['taint'] in-place for convenience.
    """
    if graph.number_of_nodes() == 0:
        return {}

    # Initialise: sources start at 1.0, everything else at 0.0
    for n, attrs in graph.nodes(data=True):
        graph.nodes[n]["taint"] = 1.0 if attrs.get("is_source") else 0.0

    for _step in range(k):
        new_taint: dict[int, float] = {}

        for v, attrs in graph.nodes(data=True):
            # Sanitizer nodes absorb all taint — they never propagate onwards
            if attrs.get("is_sanitizer"):
                new_taint[v] = 0.0
                continue

            current = attrs.get("taint", 0.0)

            # Aggregate incoming DATA_FLOW / RETURN_FLOW from predecessors
            incoming: list[float] = []
            for u in graph.predecessors(v):
                edge_data = graph.get_edge_data(u, v, default={})
                if edge_data.get("type") in FLOW_TYPES:
                    u_taint = graph.nodes[u].get("taint", 0.0)
                    # If predecessor is a sanitizer, taint is blocked
                    if not graph.nodes[u].get("is_sanitizer", False):
                        incoming.append(u_taint * TAINT_DECAY)

            propagated = max(incoming, default=0.0)
            new_taint[v] = max(current, propagated)

        # Apply new taint scores
        for v, score in new_taint.items():
            graph.nodes[v]["taint"] = score

    taint_map = {n: graph.nodes[n].get("taint", 0.0) for n in graph.nodes}
    n_tainted = sum(1 for s in taint_map.values() if s > 0)
    log.debug("[GNN] Propagation done — %d/%d nodes tainted after %d hops",
              n_tainted, graph.number_of_nodes(), k)
    return taint_map
