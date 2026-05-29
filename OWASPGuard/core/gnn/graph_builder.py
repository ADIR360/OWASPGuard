"""
GNN Code Property Graph Builder
================================
Converts source code into a Code Property Graph (CPG) combining:
  AST, DATA_FLOW, RETURN_FLOW, and CALL edges.

Node attributes: node_id, token, node_type, line, col, depth,
                 is_source, is_sink, is_sanitizer, sink_category, taint
Edge attributes: type — AST | DATA_FLOW | RETURN_FLOW | CALL
"""
from __future__ import annotations
import ast
import logging
import re
import warnings
from typing import Any
import networkx as nx
from core.gnn.vuln_patterns import TAINT_SOURCES, TAINT_SINKS, SANITIZERS

log = logging.getLogger(__name__)

_TS_JS_LANG = None
_TS_PY_LANG = None


def _get_ts_lang(lang: str):
    global _TS_JS_LANG, _TS_PY_LANG
    if lang in ("javascript", "typescript", "jsx", "tsx"):
        if _TS_JS_LANG is None:
            try:
                from tree_sitter import Language
                import tree_sitter_javascript as tsjs
                _TS_JS_LANG = Language(tsjs.language())
            except Exception as exc:
                log.debug("[CPG] tree-sitter-js unavailable: %s", exc)
        return _TS_JS_LANG
    if lang == "python":
        if _TS_PY_LANG is None:
            try:
                from tree_sitter import Language
                import tree_sitter_python as tspy
                _TS_PY_LANG = Language(tspy.language())
            except Exception as exc:
                log.debug("[CPG] tree-sitter-py unavailable: %s", exc)
        return _TS_PY_LANG
    return None


def build_cpg(source: str, lang: str, file_path: str = "") -> nx.DiGraph:
    """Build a Code Property Graph from source code. Public entry point."""
    graph = nx.DiGraph()
    graph.graph.update({"lang": lang, "file_path": file_path})
    if lang == "python":
        _build_python_cpg(source, graph, file_path)
    elif lang in ("javascript", "typescript", "jsx", "tsx"):
        ts = _get_ts_lang(lang)
        if ts:
            _build_js_cpg_ts(source, graph, file_path, ts)
        else:
            _build_js_cpg_regex(source, graph, file_path)
    return graph


# ── Annotation helpers ────────────────────────────────────────────────────────

def _annotate(graph: nx.DiGraph, nid: int, token: str, lang: str):
    sources = TAINT_SOURCES.get(lang, {})
    for patterns in sources.values():
        if any(p in token for p in patterns):
            graph.nodes[nid]["is_source"] = True
            break
    for cat, info in TAINT_SINKS.items():
        if any(p in token for p in info.get(lang, [])):
            graph.nodes[nid]["is_sink"] = True
            graph.nodes[nid]["sink_category"] = cat
            break
    for san_info in SANITIZERS.values():
        if any(p in token for p in san_info.get(lang, [])):
            graph.nodes[nid]["is_sanitizer"] = True
            break


def _blank_node(nid: int, token: str, node_type: str, line: int, col: int) -> dict:
    return dict(node_id=nid, token=token[:120], node_type=node_type, line=line,
                col=col, depth=0, is_source=False, is_sink=False,
                is_sanitizer=False, sink_category="", taint=0.0)


# ── Python CPG ────────────────────────────────────────────────────────────────

class _PyVisitor(ast.NodeVisitor):
    def __init__(self, g: nx.DiGraph, source: str, file_path: str):
        self.g = g; self.lines = source.splitlines()
        self.file_path = file_path; self._nid = 0; self._depth = 0
        self._scope: list[str] = []; self._parent: int | None = None
        self._vars: dict[str, int] = {}
        self._func_defs: dict[str, list[int]] = {}   # fname → [return_nids]
        self._calls: list[tuple[int, str]] = []

    def _add(self, token: str, nt: str, line: int, col: int) -> int:
        nid = self._nid; self._nid += 1
        self.g.add_node(nid, **_blank_node(nid, token, nt, line, col))
        self.g.nodes[nid]["depth"] = self._depth
        _annotate(self.g, nid, token, "python")
        if self._parent is not None:
            self.g.add_edge(self._parent, nid, type="AST")
        return nid

    def _tok(self, node) -> str:
        if isinstance(node, ast.Name): return node.id
        if isinstance(node, ast.Constant): return repr(node.value)[:60]
        if isinstance(node, ast.Attribute):
            return f"{self._tok(node.value)}.{node.attr}"
        if isinstance(node, ast.Subscript):
            return f"{self._tok(node.value)}[...]"
        if isinstance(node, ast.Call):
            return f"{self._tok(node.func)}(...)"
        if isinstance(node, ast.JoinedStr): return "f-string"
        return type(node).__name__

    def _extract_names(self, node) -> list[str]:
        """Recursively collect all Name ids from any AST expression.

        Handles: Name, Attribute chains, Subscript, BinOp (+, %, etc.),
        Call args, JoinedStr (f-strings), IfExp, BoolOp, UnaryOp.
        This ensures taint flows through string concatenation like:
            cursor.execute('SELECT... ' + user_id)
        """
        names: list[str] = []
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.extend(self._extract_names(node.value))
        elif isinstance(node, ast.Subscript):
            names.extend(self._extract_names(node.value))
        elif isinstance(node, ast.BinOp):
            names.extend(self._extract_names(node.left))
            names.extend(self._extract_names(node.right))
        elif isinstance(node, ast.BoolOp):
            for v in node.values:
                names.extend(self._extract_names(v))
        elif isinstance(node, ast.UnaryOp):
            names.extend(self._extract_names(node.operand))
        elif isinstance(node, ast.IfExp):
            names.extend(self._extract_names(node.body))
            names.extend(self._extract_names(node.orelse))
        elif isinstance(node, ast.Call):
            for a in node.args:
                names.extend(self._extract_names(a))
            for kw in node.keywords:
                names.extend(self._extract_names(kw.value))
        elif isinstance(node, ast.JoinedStr):
            for v in node.values:
                if isinstance(v, ast.FormattedValue):
                    names.extend(self._extract_names(v.value))
        return names

    def visit_FunctionDef(self, node):
        fn_nid = self._add(f"def {node.name}", "FUNC_DEF", node.lineno, node.col_offset)
        self._scope.append(node.name)
        self._func_defs.setdefault(node.name, [])
        old, self._parent, self._depth = self._parent, fn_nid, self._depth + 1
        for arg in node.args.args:
            pnid = self._add(arg.arg, "PARAM", node.lineno, arg.col_offset)
            self._vars[arg.arg] = pnid
        self.generic_visit(node)
        self._depth -= 1; self._parent = old; self._scope.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Assign(self, node):
        rhs = self._tok(node.value)
        nid = self._add(rhs, "ASSIGN", node.lineno, node.col_offset)
        # Propagate taint from ALL names referenced in the RHS expression
        for name in self._extract_names(node.value):
            pred = self._vars.get(name)
            if pred is not None:
                self.g.add_edge(pred, nid, type="DATA_FLOW")
        if isinstance(node.value, ast.Call):
            self._calls.append((nid, self._tok(node.value.func)))
        for t in node.targets:
            if isinstance(t, ast.Name): self._vars[t.id] = nid
        old, self._parent = self._parent, nid
        self.generic_visit(node); self._parent = old

    def visit_Return(self, node):
        scope = self._scope[-1] if self._scope else "__top__"
        tok = self._tok(node.value) if node.value else "None"
        nid = self._add(f"return {tok}", "RETURN", node.lineno, node.col_offset)
        if node.value and isinstance(node.value, ast.Name):
            pred = self._vars.get(node.value.id)
            if pred is not None: self.g.add_edge(pred, nid, type="DATA_FLOW")
        self._func_defs.setdefault(scope, []).append(nid)
        self.generic_visit(node)

    def visit_Call(self, node):
        tok = self._tok(node.func)
        nid = self._add(f"{tok}(...)", "CALL", node.lineno, node.col_offset)
        # Extract all Name ids from all arguments (handles BinOp, f-string, etc.)
        for arg in node.args:
            for name in self._extract_names(arg):
                pred = self._vars.get(name)
                if pred is not None:
                    self.g.add_edge(pred, nid, type="DATA_FLOW")
        for kw in node.keywords:
            for name in self._extract_names(kw.value):
                pred = self._vars.get(name)
                if pred is not None:
                    self.g.add_edge(pred, nid, type="DATA_FLOW")
        self._calls.append((nid, tok))
        old, self._parent = self._parent, nid
        self.generic_visit(node); self._parent = old

    def visit_JoinedStr(self, node):
        nid = self._add("f-string", "ASSIGN", node.lineno, 0)
        for val in node.values:
            if isinstance(val, ast.FormattedValue) and isinstance(val.value, ast.Name):
                pred = self._vars.get(val.value.id)
                if pred is not None: self.g.add_edge(pred, nid, type="DATA_FLOW")
        old, self._parent = self._parent, nid
        self.generic_visit(node); self._parent = old

    def finalize(self):
        for call_nid, callee in self._calls:
            for ret_nid in self._func_defs.get(callee, []):
                self.g.add_edge(ret_nid, call_nid, type="RETURN_FLOW")


def _build_python_cpg(source: str, graph: nx.DiGraph, file_path: str):
    # Skip non-Python "files" — NVD samples use nvd://CVE-... as file_path
    # and the source is a CVE description, not Python code.
    if not str(file_path).endswith((".py", ".pyw")) and (
        str(file_path).startswith(("nvd://", "http://", "https://", "synthetic:"))
        or ":" not in str(file_path)[-6:]  # no extension at all
    ):
        return
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source, filename=file_path)
    except SyntaxError as e:
        log.debug("[CPG-Py] SyntaxError %s: %s", file_path, e); return
    v = _PyVisitor(graph, source, file_path)
    v.visit(tree); v.finalize()
    log.debug("[CPG-Py] %s: %d nodes %d edges", file_path,
              graph.number_of_nodes(), graph.number_of_edges())


# ── JavaScript CPG via tree-sitter ───────────────────────────────────────────

def _build_js_cpg_ts(source: str, graph: nx.DiGraph, file_path: str, ts_lang):
    try:
        from tree_sitter import Parser
        p = Parser(ts_lang)
        tree = p.parse(source.encode())
    except Exception as e:
        log.debug("[CPG-JS/TS] parse error %s: %s", file_path, e)
        _build_js_cpg_regex(source, graph, file_path); return

    nid = [0]; var_nodes: dict[str, int] = {}
    func_rets: dict[str, list[int]] = {}
    calls: list[tuple[int, str]] = []
    scope: list[str] = []

    def new_node(token: str, nt: str, line: int, col: int) -> int:
        n = nid[0]; nid[0] += 1
        graph.add_node(n, **_blank_node(n, token, nt, line, col))
        _annotate(graph, n, token, "javascript")
        return n

    def walk(ts_node, parent: int | None = None):
        txt = ts_node.text.decode(errors="replace")
        ln = ts_node.start_point[0] + 1
        col = ts_node.start_point[1]
        nt = ts_node.type

        if nt in ("function_declaration", "arrow_function",
                  "function_expression", "method_definition"):
            nc = ts_node.child_by_field_name("name")
            fname = nc.text.decode() if nc else f"fn_{nid[0]}"
            n = new_node(f"function {fname}", "FUNC_DEF", ln, col)
            scope.append(fname); func_rets.setdefault(fname, [])
        elif nt in ("call_expression", "new_expression"):
            n = new_node(txt[:80], "CALL", ln, col)
            fc = ts_node.child_by_field_name("function")
            if fc: calls.append((n, fc.text.decode()))
        elif nt == "return_statement":
            n = new_node(txt[:80], "RETURN", ln, col)
            if scope: func_rets[scope[-1]].append(n)
        elif nt in ("variable_declarator", "assignment_expression"):
            n = new_node(txt[:80], "ASSIGN", ln, col)
            nc = ts_node.child_by_field_name("name")
            if nc: var_nodes[nc.text.decode()] = n
        elif nt in ("formal_parameters", "required_parameter"):
            n = new_node(txt[:60], "PARAM", ln, col)
        elif nt in ("string", "template_string", "number"):
            n = new_node(txt[:60], "LITERAL", ln, col)
        elif nt == "identifier":
            n = new_node(txt, "ATTR", ln, col)
        else:
            n = new_node(txt[:40] if len(txt) < 40 else nt, "UNKNOWN", ln, col)

        if parent is not None:
            graph.add_edge(parent, n, type="AST")

        for child in ts_node.children:
            walk(child, n)

        if nt in ("function_declaration", "arrow_function",
                  "function_expression", "method_definition"):
            if scope: scope.pop()

    walk(tree.root_node)

    for call_nid, callee in calls:
        for ret_nid in func_rets.get(callee, []):
            graph.add_edge(ret_nid, call_nid, type="RETURN_FLOW")

    log.debug("[CPG-JS/TS] %s: %d nodes %d edges",
              file_path, graph.number_of_nodes(), graph.number_of_edges())


# ── JS regex fallback ────────────────────────────────────────────────────────

_JS_SRC_RE = re.compile(
    r'(?:req\.(?:body|query|params|headers|cookies)|request\.body'
    r'|ctx\.(?:request\.body|query)|event\.body|location\.search'
    r'|document\.URL|URLSearchParams|document\.cookie)\b'
)
_JS_SINK_RE = re.compile(
    r'(?:\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\('
    r'|eval\s*\(|exec(?:Sync)?\s*\(|spawn\s*\('
    r'|\.query\s*\(|\.execute\s*\(|fetch\s*\('
    r'|axios\.(?:get|post|put|delete)\s*\('
    r'|fs\.(?:readFile|writeFile|createReadStream)\s*\('
    r'|path\.join\s*\(|res\.redirect\s*\('
    r'|pickle\.loads?\s*\(|yaml\.load\s*\()'
)
_JS_SAN_RE = re.compile(
    r'(?:DOMPurify\.sanitize|sanitizeHtml|html\.escape'
    r'|encodeURIComponent|shlex\.quote|path\.basename)\s*\('
)


def _build_js_cpg_regex(source: str, graph: nx.DiGraph, file_path: str):
    nid = 0
    for ln, line in enumerate(source.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("//"): continue
        for m in _JS_SRC_RE.finditer(line):
            graph.add_node(nid, **_blank_node(nid, m.group()[:80], "ATTR", ln, m.start()))
            graph.nodes[nid]["is_source"] = True
            nid += 1
        for m in _JS_SINK_RE.finditer(line):
            graph.add_node(nid, **_blank_node(nid, m.group()[:80], "CALL", ln, m.start()))
            graph.nodes[nid]["is_sink"] = True
            nid += 1
        for m in _JS_SAN_RE.finditer(line):
            graph.add_node(nid, **_blank_node(nid, m.group()[:80], "CALL", ln, m.start()))
            graph.nodes[nid]["is_sanitizer"] = True
            nid += 1
    log.debug("[CPG-JS/regex] %s: %d nodes", file_path, graph.number_of_nodes())
