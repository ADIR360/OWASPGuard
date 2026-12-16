"""
feature_extractor.py
====================
Converts a networkx CPG (from graph_builder.py) into a PyG Data object.

Node feature vector (10-dim, all floats [0,1]):
  [0] is_source   [1] is_sink    [2] is_sanitizer  [3] taint
  [4] depth_norm  [5] FUNC_DEF   [6] CALL           [7] ASSIGN
  [8] PARAM       [9] RETURN

Public API:
  cpg_to_pyg(graph, label=None)          -> Data | None
  graphs_to_dataset(graph_label_pairs)   -> List[Data]
"""
from __future__ import annotations
import logging
from typing import Optional

log = logging.getLogger(__name__)

_NODE_TYPE_IDX: dict[str, int] = {
    "FUNC_DEF": 5, "CALL": 6, "ASSIGN": 7, "PARAM": 8, "RETURN": 9,
}
FEATURE_DIM = 10
_MAX_DEPTH  = 20


def cpg_to_pyg(graph, label: Optional[int] = None):
    """Convert a networkx DiGraph CPG to a PyG Data object."""
    try:
        import torch
        from torch_geometric.data import Data
    except ImportError:
        log.debug("[FeatExt] PyG not available")
        return None

    if graph is None or graph.number_of_nodes() == 0:
        return None

    nodes    = list(graph.nodes())
    node_map = {n: i for i, n in enumerate(nodes)}
    n        = len(nodes)
    x        = torch.zeros((n, FEATURE_DIM), dtype=torch.float32)

    for nid in nodes:
        i    = node_map[nid]
        attr = graph.nodes[nid]
        x[i, 0] = float(bool(attr.get("is_source", False)))
        x[i, 1] = float(bool(attr.get("is_sink", False)))
        x[i, 2] = float(bool(attr.get("is_sanitizer", False)))
        x[i, 3] = float(attr.get("taint", 0.0))
        x[i, 4] = min(1.0, (attr.get("depth") or 0) / _MAX_DEPTH)
        fi = _NODE_TYPE_IDX.get(attr.get("node_type", ""))
        if fi is not None:
            x[i, fi] = 1.0

    src_list, dst_list = [], []
    for u, v in graph.edges():
        if u in node_map and v in node_map:
            src_list += [node_map[u], node_map[v]]
            dst_list += [node_map[v], node_map[u]]

    if src_list:
        edge_index = __import__("torch").tensor([src_list, dst_list], dtype=__import__("torch").long)
    else:
        edge_index = __import__("torch").zeros((2, 0), dtype=__import__("torch").long)

    data           = Data(x=x, edge_index=edge_index)
    data.num_nodes = n
    data.file_path = graph.graph.get("file_path", "")
    data.lang      = graph.graph.get("lang", "")

    if label is not None:
        data.y = __import__("torch").tensor([label], dtype=__import__("torch").float32)

    return data


def graphs_to_dataset(graph_label_pairs: list) -> list:
    """Batch-convert (graph, label) tuples to PyG Data objects."""
    out = []
    for graph, label in graph_label_pairs:
        try:
            d = cpg_to_pyg(graph, label=label)
            if d is not None:
                out.append(d)
        except Exception as exc:
            log.debug("[FeatExt] Skip graph — %s", exc)
    log.info("[FeatExt] Converted %d/%d graphs", len(out), len(graph_label_pairs))
    return out
