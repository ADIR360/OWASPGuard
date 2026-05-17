"""
static_vuln_analyzer.py — Production-Grade Deterministic Vulnerability Analyzer
================================================================================
Replaces pattern-matching heuristics with compiler-grade static analysis.

PIPELINE
────────
  Layer 1 · Non-code / test / minified file guard          (instant bail-out)
  Layer 2 · Import resolver                                 (knows what every name IS)
  Layer 3 · Intra-file call graph                           (function → body mapping)
  Layer 4 · Taint engine  ←  the heart                     (sources → sinks via AST)
      ├── Alias tracking         x=y; z=x; sink(z) is caught
      ├── String op modeling     f"…{t}…", +, %, .format() all propagate taint
      ├── Type coercion gates    int()/float() neutralises injection risk
      ├── Sanitizer flow check   sanitizer must actually reach the sink
      ├── Branch unioning        if/else states merged conservatively
      └── Loop fixpoint          2-pass until taint set stabilises
  Layer 5 · Context-sensitive sink checker                  (per vuln-type logic)
      ├── SQL  — parameterised vs concatenated query detection
      ├── CMD  — shell=True vs list args, argument quoting
      ├── PATH — path containment check, secure_filename flow
      └── DESER — is the data from a user-controlled source?
  Layer 6 · Validation detector                             (reduces false positives)
      ├── isinstance / type guards
      ├── regex validation (re.match/fullmatch on input)
      ├── allowlist membership checks
      └── early-return / raise on validation failure
  Layer 7 · Evidence ranker & confidence scorer             (explains every decision)

API (unchanged from original)
─────────────────────────────
  result = analyze_code_patterns(code, vuln_type, file_path, line_number)
  result.verdict_hint         "SAFE" | "DANGEROUS" | "UNKNOWN"
  result.confidence           float 0-1
  result.safe_patterns        list[str]
  result.dangerous_patterns   list[str]
  result.data_flow            source→sink description
  result.evidence             list[(line_no, description)]
"""
from __future__ import annotations

import ast
import re
import copy
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

log = logging.getLogger(__name__)

SAFE_CONFIDENCE_THRESHOLD      = 0.88
DANGEROUS_CONFIDENCE_THRESHOLD = 0.82
MAX_CALL_DEPTH                 = 4       # recursion guard for intra-file calls
MAX_LOOP_PASSES                = 2       # fixpoint iterations for loops


# ══════════════════════════════════════════════════════════════════════════════
# § 1  Source / sink / sanitizer registries
# ══════════════════════════════════════════════════════════════════════════════

# request.<attr> accesses that introduce user-controlled taint
HTTP_TAINT_ATTRS: FrozenSet[str] = frozenset({
    "args", "form", "json", "data", "values", "cookies",
    "headers", "files", "POST", "GET", "PUT", "PATCH",
    "stream", "environ", "query_string",
})

# Names whose *value* is always a taint source (module-level references)
GLOBAL_TAINT_NAMES: Dict[str, str] = {
    "argv":    "cli_args",
    "environ": "environment",
}

# Function-call-level taint sources  (bare calls, no object)
CALL_TAINT_SOURCES: Dict[str, str] = {
    "input":     "user_input",
    "raw_input": "user_input",
    "getenv":    "env_var",
    "getpass":   "user_input",
}

# (module_alias, attr) → taint label for module-attribute sources
MODULE_ATTR_SOURCES: Dict[Tuple[str, str], str] = {
    ("sys",      "argv"):    "cli_args",
    ("os",       "environ"): "environment",
    ("os",       "getenv"):  "environment",
    ("environ",  None):      "environment",  # from os import environ
}

# ── Sanitizers ────────────────────────────────────────────────────────────────
# (obj_name_or_None, func_name, frozenset_of_cleared_vuln_types)
# obj_name=None → bare function call;  "*" → any object
SANITIZER_TABLE: List[Tuple[Optional[str], str, FrozenSet[str]]] = [
    # Type coercions eliminate injection risk for SQL / CMD
    (None, "int",             frozenset({"sql_injection","sqli","command_injection","os_command_injection"})),
    (None, "float",           frozenset({"sql_injection","sqli","command_injection","os_command_injection"})),
    (None, "bool",            frozenset({"sql_injection","sqli","command_injection","os_command_injection"})),
    # HTML escaping
    ("html",        "escape", frozenset({"xss","cross_site_scripting"})),
    ("markupsafe",  "escape", frozenset({"xss","cross_site_scripting"})),
    (None,          "escape", frozenset({"xss","cross_site_scripting"})),
    ("bleach",      "clean",  frozenset({"xss","cross_site_scripting"})),
    # Shell quoting
    ("shlex",  "quote",           frozenset({"command_injection","os_command_injection"})),
    ("pipes",  "quote",           frozenset({"command_injection","os_command_injection"})),
    # Path sanitizers
    (None,     "secure_filename", frozenset({"path_traversal","directory_traversal"})),
    # SQL escaping (partial — still better than nothing)
    (None,     "quote",           frozenset({"sql_injection","sqli"})),
    (None,     "sanitize",        frozenset({"sql_injection","sqli","xss","cross_site_scripting"})),
    ("re",     "escape",          frozenset({"sql_injection","sqli"})),
]

# ── ORM methods that are inherently safe for SQL injection ────────────────────
ORM_SAFE_METHODS: FrozenSet[str] = frozenset({
    "filter", "filter_by", "get", "exclude", "annotate", "aggregate",
    "get_or_create", "update_or_create", "select_related", "prefetch_related",
    "values", "values_list", "only", "defer", "order_by",
    "query",  # SQLAlchemy session.query(Model)
    "execute",  # SQLAlchemy text() with bound params — checked separately
})

# ── Auth / access-control decorators that narrow attack surface ───────────────
AUTH_DECORATORS: FrozenSet[str] = frozenset({
    "login_required", "require_auth", "require_login", "jwt_required",
    "token_required", "permission_required", "authenticated",
    "requires_auth", "auth_required", "admin_required",
    "staff_member_required", "verify_token", "require_permission",
    "authenticated_user",
})

# ── Command-execution sinks ───────────────────────────────────────────────────
CMD_BARE_SINKS: FrozenSet[str] = frozenset({
    "system", "popen", "exec", "eval", "execv", "execve",
    "execvp", "spawnl", "spawnle",
})
CMD_SUBPROCESS_SINKS: FrozenSet[str] = frozenset({
    "run", "Popen", "call", "check_output", "check_call",
    "getoutput", "getstatusoutput",
})

# ── Dangerous deserialization sinks ──────────────────────────────────────────
DESER_SINKS: Dict[str, Set[str]] = {
    "pickle":     {"load", "loads"},
    "marshal":    {"load", "loads"},
    "yaml":       {"load", "load_all"},
    "jsonpickle": {"decode"},
    "shelve":     {"open"},
    "dill":       {"load", "loads"},
    "cloudpickle":{"load", "loads"},
}


# ══════════════════════════════════════════════════════════════════════════════
# § 2  Result dataclass (API-compatible + richer fields)
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class StaticAnalysisResult:
    verdict_hint:       str   = "UNKNOWN"
    confidence:         float = 0.0
    safe_patterns:      List[str] = field(default_factory=list)
    dangerous_patterns: List[str] = field(default_factory=list)
    data_flow:          str   = ""
    evidence:           List[Tuple[int, str]] = field(default_factory=list)
    summary:            str   = ""


# ══════════════════════════════════════════════════════════════════════════════
# § 3  Taint State
# ══════════════════════════════════════════════════════════════════════════════

class TaintState:
    """
    Maps variable names to the set of taint labels they carry.

    A taint label is a string like "HTTP_ARGS", "cli_args", etc.
    Special prefixes:
      "TYPECAST_int:<label>"   — original taint but cast to int (safe for SQL/CMD)
    """

    def __init__(self) -> None:
        self._taint:     Dict[str, Set[str]] = {}   # name → labels
        self._sanitized: Dict[str, Set[str]] = {}   # name → cleared vuln-types
        self._linemap:   Dict[str, int]      = {}   # name → line where tainted

    # ── Readers ───────────────────────────────────────────────────────────────

    def labels(self, name: str) -> Set[str]:
        return self._taint.get(name, set())

    def is_tainted(self, name: str) -> bool:
        return bool(self._taint.get(name))

    def cleared_for(self, name: str) -> Set[str]:
        return self._sanitized.get(name, set())

    def taint_line(self, name: str) -> int:
        return self._linemap.get(name, 0)

    def is_safe_for(self, name: str, vuln_type: str) -> bool:
        """Return True if *name* is safe for *vuln_type* (not tainted OR sanitized)."""
        if not self.is_tainted(name):
            return True
        if vuln_type in self._sanitized.get(name, set()):
            return True
        # Type-cast gate: TYPECAST_int/float/bool removes injection risk
        for label in self._taint.get(name, set()):
            if label.startswith("TYPECAST_int:") or label.startswith("TYPECAST_float:") or label.startswith("TYPECAST_bool:"):
                if vuln_type in ("sql_injection","sqli","command_injection","os_command_injection"):
                    return True
        return False

    def all_tainted_vars(self) -> Iterator[Tuple[str, Set[str]]]:
        for name, labels in self._taint.items():
            if labels:
                yield name, labels

    # ── Writers ───────────────────────────────────────────────────────────────

    def assign(self, name: str, labels: Set[str], line: int = 0) -> None:
        if labels:
            self._taint[name] = set(labels)
            self._linemap[name] = line
            # Overwrite clears previous sanitization for this var
            self._sanitized.pop(name, None)
        else:
            self._taint.pop(name, None)
            self._sanitized.pop(name, None)
            self._linemap.pop(name, None)

    def augment(self, name: str, labels: Set[str], line: int = 0) -> None:
        """x += expr — union of existing and new labels."""
        existing = self._taint.get(name, set())
        self.assign(name, existing | labels, line)

    def sanitize(self, name: str, vuln_types: FrozenSet[str]) -> None:
        if name not in self._sanitized:
            self._sanitized[name] = set()
        self._sanitized[name].update(vuln_types)

    # ── Merge / copy ──────────────────────────────────────────────────────────

    def copy(self) -> "TaintState":
        new = TaintState()
        new._taint     = {k: set(v) for k, v in self._taint.items()}
        new._sanitized = {k: set(v) for k, v in self._sanitized.items()}
        new._linemap   = dict(self._linemap)
        return new

    def merge_with(self, other: "TaintState") -> "TaintState":
        """Conservative merge: union taints, intersect sanitizations."""
        result = TaintState()
        for name in set(self._taint) | set(other._taint):
            combined = self._taint.get(name, set()) | other._taint.get(name, set())
            if combined:
                result._taint[name] = combined
                result._linemap[name] = self._linemap.get(name, 0) or other._linemap.get(name, 0)
        # Only keep sanitization that was applied on BOTH paths
        for name in set(self._sanitized) & set(other._sanitized):
            both = self._sanitized[name] & other._sanitized[name]
            if both:
                result._sanitized[name] = both
        return result

    def is_subset_of(self, other: "TaintState") -> bool:
        """Used for fixpoint detection in loops."""
        for name, labels in self._taint.items():
            if labels - other._taint.get(name, set()):
                return False
        return True


# ══════════════════════════════════════════════════════════════════════════════
# § 4  Import resolver
# ══════════════════════════════════════════════════════════════════════════════

class ImportRegistry:
    """
    Tracks:
      import X as Y            → alias_to_module["Y"] = "X"
      from X import Y as Z     → alias_to_module["Z"] = "X.Y"
      from X import *          → star_imports.add("X")
    """

    def __init__(self, tree: ast.Module) -> None:
        self.alias_to_module: Dict[str, str] = {}
        self.star_imports:    Set[str]        = set()
        self._walk(tree)

    def _walk(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    key = alias.asname or alias.name.split(".")[0]
                    self.alias_to_module[key] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    if alias.name == "*":
                        self.star_imports.add(node.module)
                    else:
                        key = alias.asname or alias.name
                        self.alias_to_module[key] = f"{node.module}.{alias.name}"

    def resolve(self, name: str) -> Optional[str]:
        return self.alias_to_module.get(name)

    def module_of(self, name: str) -> Optional[str]:
        """Return the top-level module for an alias."""
        full = self.alias_to_module.get(name, "")
        return full.split(".")[0] if full else None


# ══════════════════════════════════════════════════════════════════════════════
# § 5  Expression taint evaluator
# ══════════════════════════════════════════════════════════════════════════════

class ExprTaint:
    """
    Computes the taint label-set for any AST expression node given the current
    TaintState.  Returns set[str] (empty = not tainted).
    """

    def __init__(
        self,
        state:     TaintState,
        imports:   ImportRegistry,
        func_returns: Dict[str, Set[str]],   # func_name → labels it might return
    ) -> None:
        self._s  = state
        self._im = imports
        self._fr = func_returns

    def eval(self, node: Optional[ast.expr]) -> Set[str]:
        if node is None:
            return set()
        handler = getattr(self, f"_e_{type(node).__name__}", self._e_default)
        return handler(node)

    # ── Leaf nodes ────────────────────────────────────────────────────────────

    def _e_Constant(self, n: ast.Constant) -> Set[str]:
        return set()

    def _e_Name(self, n: ast.Name) -> Set[str]:
        # Global taint names (sys.argv → argv after import)
        if n.id in GLOBAL_TAINT_NAMES:
            return {GLOBAL_TAINT_NAMES[n.id]}
        return set(self._s.labels(n.id))

    def _e_Attribute(self, n: ast.Attribute) -> Set[str]:
        # ── request.args / request.form / etc. ───────────────────────────────
        if isinstance(n.value, ast.Name):
            obj = n.value.id
            attr = n.attr
            if obj == "request" and attr in HTTP_TAINT_ATTRS:
                return {f"HTTP_{attr.upper()}"}
            # sys.argv, os.environ
            mod = self._im.module_of(obj) or obj
            key = (mod, attr)
            if key in MODULE_ATTR_SOURCES:
                return {MODULE_ATTR_SOURCES[key]}
            # If the object itself is tainted, attribute access is also tainted
            obj_taint = self._s.labels(obj)
            if obj_taint:
                return set(obj_taint)
        # Nested attribute: a.b.c — evaluate a.b first
        parent_taint = self.eval(n.value)
        if parent_taint:
            return parent_taint
        return set()

    def _e_Subscript(self, n: ast.Subscript) -> Set[str]:
        # container[key] — tainted if container is tainted
        container = self.eval(n.value)
        # Also eval the slice (e.g. tainted key)
        slice_taint = self.eval(n.slice if not isinstance(n.slice, ast.Index) else n.slice.value)  # type: ignore[attr-defined]
        return container | slice_taint

    # ── Composite nodes ───────────────────────────────────────────────────────

    def _e_BinOp(self, n: ast.BinOp) -> Set[str]:
        # a + b, a % b, etc. — if either side is tainted, result is
        return self.eval(n.left) | self.eval(n.right)

    def _e_JoinedStr(self, n: ast.JoinedStr) -> Set[str]:
        # f"…{expr}…" — any interpolated taint contaminates the whole string
        result: Set[str] = set()
        for v in n.values:
            if isinstance(v, ast.FormattedValue):
                result |= self.eval(v.value)
        return result

    def _e_IfExp(self, n: ast.IfExp) -> Set[str]:
        return self.eval(n.body) | self.eval(n.orelse)

    def _e_BoolOp(self, n: ast.BoolOp) -> Set[str]:
        result: Set[str] = set()
        for v in n.values:
            result |= self.eval(v)
        return result

    def _e_UnaryOp(self, n: ast.UnaryOp) -> Set[str]:
        return self.eval(n.operand)

    def _e_Compare(self, _: ast.Compare) -> Set[str]:
        # Comparisons produce bool — not tainted
        return set()

    def _e_List(self, n: ast.List) -> Set[str]:
        r: Set[str] = set()
        for e in n.elts: r |= self.eval(e)
        return r

    def _e_Tuple(self, n: ast.Tuple) -> Set[str]:
        r: Set[str] = set()
        for e in n.elts: r |= self.eval(e)
        return r

    def _e_Dict(self, n: ast.Dict) -> Set[str]:
        r: Set[str] = set()
        for k in n.keys:
            if k: r |= self.eval(k)
        for v in n.values: r |= self.eval(v)
        return r

    def _e_ListComp(self, n: ast.ListComp) -> Set[str]:
        r: Set[str] = set()
        for g in n.generators: r |= self.eval(g.iter)
        return r

    def _e_GeneratorExp(self, n: ast.GeneratorExp) -> Set[str]:
        r: Set[str] = set()
        for g in n.generators: r |= self.eval(g.iter)
        return r

    # ── Call nodes (most complex) ─────────────────────────────────────────────

    def _e_Call(self, n: ast.Call) -> Set[str]:
        func_name, obj_name, full_path = self._resolve_call(n)

        # ── Taint sources ──────────────────────────────────────────────────
        if func_name in CALL_TAINT_SOURCES and obj_name is None:
            return {CALL_TAINT_SOURCES[func_name]}

        # request.args.get(key, default) → tainted
        if func_name == "get":
            parent_taint = self.eval(n.func.value) if isinstance(n.func, ast.Attribute) else set()  # type: ignore[union-attr]
            if parent_taint:
                return parent_taint
            # Handle request.args.get(...)
            if isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Attribute):
                if isinstance(n.func.value.value, ast.Name) and n.func.value.value.id == "request":
                    if n.func.value.attr in HTTP_TAINT_ATTRS:
                        return {f"HTTP_{n.func.value.attr.upper()}"}

        # ── Type coercions — partial sanitization ──────────────────────────
        if func_name in ("int", "float", "bool") and obj_name is None and n.args:
            inner = self.eval(n.args[0])
            if inner:
                # Wrap labels to indicate type coercion (blocks SQL/CMD injection)
                coerced = {f"TYPECAST_{func_name}:{lbl}" for lbl in inner}
                return coerced
            return set()

        if func_name == "str" and obj_name is None and n.args:
            # str() does NOT sanitize — pass through raw taint
            return self.eval(n.args[0])

        # ── Sanitizer check ────────────────────────────────────────────────
        if self._is_sanitizer(func_name, obj_name, full_path):
            # Sanitizer consumes taint — return nothing
            return set()

        # ── ORM methods → safe for SQL injection ──────────────────────────
        if func_name in ORM_SAFE_METHODS and obj_name:
            return set()  # result of ORM call is not SQL-injectable

        # ── User-defined function returns ──────────────────────────────────
        if func_name and func_name in self._fr:
            return set(self._fr[func_name])

        # ── Conservative: any tainted arg taints the return value ─────────
        all_arg_taint: Set[str] = set()
        for arg in n.args:
            all_arg_taint |= self.eval(arg)
        for kw in n.keywords:
            if kw.value:
                all_arg_taint |= self.eval(kw.value)
        if isinstance(n.func, ast.Attribute):
            obj_taint = self.eval(n.func.value)
            all_arg_taint |= obj_taint
        return all_arg_taint

    def _e_default(self, _: ast.expr) -> Set[str]:
        return set()

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _resolve_call(self, n: ast.Call) -> Tuple[Optional[str], Optional[str], str]:
        """(func_name, obj_name, dotted_path)"""
        if isinstance(n.func, ast.Name):
            real = self._im.alias_to_module.get(n.func.id, n.func.id)
            return n.func.id, None, real
        if isinstance(n.func, ast.Attribute):
            attr = n.func.attr
            val  = n.func.value
            if isinstance(val, ast.Name):
                mod = self._im.alias_to_module.get(val.id, val.id)
                return attr, val.id, f"{mod}.{attr}"
            if isinstance(val, ast.Attribute):
                # a.b.c() — parent is a.b
                parent_path = ast.unparse(val) if hasattr(ast, "unparse") else ""
                return attr, None, f"{parent_path}.{attr}"
        return None, None, ""

    def _is_sanitizer(self, func_name: Optional[str], obj_name: Optional[str], full_path: str) -> bool:
        for obj_req, fn_req, _ in SANITIZER_TABLE:
            if fn_req != func_name:
                continue
            if obj_req is None and obj_name is None:
                return True
            if obj_req is not None:
                # match on alias, short name, or full dotted path
                if obj_name and (obj_name == obj_req or obj_name.endswith(obj_req)):
                    return True
                if full_path and (full_path.startswith(obj_req) or obj_req in full_path):
                    return True
        return False


# ══════════════════════════════════════════════════════════════════════════════
# § 6  Statement-level taint propagator
# ══════════════════════════════════════════════════════════════════════════════

class StmtTaint:
    """
    Walks a list of AST statements, updating a TaintState in-place.
    Produces a list of (line, description) evidence tuples.
    """

    def __init__(
        self,
        imports:      ImportRegistry,
        func_defs:    Dict[str, ast.FunctionDef],
        func_returns: Dict[str, Set[str]],
        max_depth:    int = MAX_CALL_DEPTH,
    ) -> None:
        self._im      = imports
        self._fdefs   = func_defs
        self._fr      = func_returns
        self._depth   = max_depth

    def run(self, stmts: List[ast.stmt], state: TaintState) -> Tuple[TaintState, List[Tuple[int, str]]]:
        evidence: List[Tuple[int, str]] = []
        for stmt in stmts:
            state, ev = self._visit(stmt, state)
            evidence.extend(ev)
        return state, evidence

    def _eval(self, node: Optional[ast.expr], state: TaintState) -> Set[str]:
        return ExprTaint(state, self._im, self._fr).eval(node)

    def _visit(self, stmt: ast.stmt, state: TaintState) -> Tuple[TaintState, List[Tuple[int, str]]]:
        evidence: List[Tuple[int, str]] = []
        line = getattr(stmt, "lineno", 0)

        # ── Assign: x = expr ──────────────────────────────────────────────
        if isinstance(stmt, ast.Assign):
            taint = self._eval(stmt.value, state)
            for target in stmt.targets:
                self._assign_target(target, taint, state, line, evidence)

        # ── AugAssign: x += expr ──────────────────────────────────────────
        elif isinstance(stmt, ast.AugAssign):
            taint = self._eval(stmt.value, state)
            if isinstance(stmt.target, ast.Name):
                existing = state.labels(stmt.target.id)
                if taint:
                    state.augment(stmt.target.id, taint, line)
                    if not existing:
                        evidence.append((line, f"'{stmt.target.id}' becomes tainted via augmented assignment"))

        # ── AnnAssign: x: T = expr ────────────────────────────────────────
        elif isinstance(stmt, ast.AnnAssign):
            if stmt.value:
                taint = self._eval(stmt.value, state)
                if isinstance(stmt.target, ast.Name):
                    state.assign(stmt.target.id, taint, line)

        # ── If / else ─────────────────────────────────────────────────────
        elif isinstance(stmt, ast.If):
            then_state, ev1 = self.run(stmt.body,   state.copy())
            else_state, ev2 = self.run(stmt.orelse, state.copy())
            evidence.extend(ev1)
            evidence.extend(ev2)
            state = then_state.merge_with(else_state)

        # ── For loop ──────────────────────────────────────────────────────
        elif isinstance(stmt, ast.For):
            # Assign loop variable from iterable taint
            iter_taint = self._eval(stmt.iter, state)
            if isinstance(stmt.target, ast.Name) and iter_taint:
                state.assign(stmt.target.id, iter_taint, line)
                evidence.append((line, f"Loop variable '{stmt.target.id}' receives taint from iterable"))
            # Run body twice for fixpoint (handles taint-accumulating loops)
            for _ in range(MAX_LOOP_PASSES):
                prev = state.copy()
                state, ev = self.run(stmt.body, state)
                evidence.extend(ev)
                if state.is_subset_of(prev):
                    break

        # ── While loop ────────────────────────────────────────────────────
        elif isinstance(stmt, ast.While):
            for _ in range(MAX_LOOP_PASSES):
                prev = state.copy()
                state, ev = self.run(stmt.body, state)
                evidence.extend(ev)
                if state.is_subset_of(prev):
                    break

        # ── With statement ────────────────────────────────────────────────
        elif isinstance(stmt, ast.With):
            for item in stmt.items:
                if item.optional_vars:
                    taint = self._eval(item.context_expr, state)
                    if isinstance(item.optional_vars, ast.Name):
                        state.assign(item.optional_vars.id, taint, line)
            state, ev = self.run(stmt.body, state)
            evidence.extend(ev)

        # ── Try / except ──────────────────────────────────────────────────
        elif isinstance(stmt, ast.Try):
            try_state,  ev1 = self.run(stmt.body,    state.copy())
            evidence.extend(ev1)
            for handler in stmt.handlers:
                h_state, ev2 = self.run(handler.body, state.copy())
                evidence.extend(ev2)
                try_state = try_state.merge_with(h_state)
            state = try_state

        # ── Function definition — defer body analysis ─────────────────────
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            pass  # Handled by call graph pre-pass

        # ── Return — mark what this function returns ───────────────────────
        # (handled at call site via func_returns)

        return state, evidence

    def _assign_target(
        self,
        target:   ast.expr,
        taint:    Set[str],
        state:    TaintState,
        line:     int,
        evidence: List[Tuple[int, str]],
    ) -> None:
        if isinstance(target, ast.Name):
            if taint and not state.is_tainted(target.id):
                evidence.append((line, f"Variable '{target.id}' tainted: {_label_desc(taint)}"))
            state.assign(target.id, taint, line)
        elif isinstance(target, (ast.Tuple, ast.List)):
            # Tuple unpacking: a, b = expr  — distribute taint to all targets
            for elt in target.elts:
                self._assign_target(elt, taint, state, line, evidence)
        elif isinstance(target, ast.Attribute):
            # self.x = tainted — track via "self.x" pseudo-name
            if isinstance(target.value, ast.Name):
                pseudo = f"{target.value.id}.{target.attr}"
                state.assign(pseudo, taint, line)
        elif isinstance(target, ast.Subscript):
            # dict[key] = tainted — mark dict as tainted
            if isinstance(target.value, ast.Name):
                state.augment(target.value.id, taint, line)


# ══════════════════════════════════════════════════════════════════════════════
# § 7  Intra-file call graph
# ══════════════════════════════════════════════════════════════════════════════

class CallGraph:
    """
    Builds a map of function_name → ast.FunctionDef for every function defined
    in the module, then computes each function's return-taint given tainted args.
    """

    def __init__(self, tree: ast.Module, imports: ImportRegistry) -> None:
        self.defs:    Dict[str, ast.FunctionDef] = {}
        self.returns: Dict[str, Set[str]]        = {}   # func → taint labels returned
        self._im = imports
        self._collect(tree)

    def _collect(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.defs[node.name] = node  # type: ignore[assignment]

    def compute_returns(self, vuln_type: str) -> None:
        """
        One-shot: for each function, see what taint it might return when called
        with tainted arguments (conservative: assume all args may be tainted).
        Depth-limited to avoid infinite recursion on mutual recursion.
        """
        for name, fdef in self.defs.items():
            self.returns[name] = self._analyse_func(fdef, depth=0)

    def _analyse_func(self, fdef: ast.FunctionDef, depth: int) -> Set[str]:
        if depth > MAX_CALL_DEPTH:
            return set()
        state = TaintState()
        # Give every argument a generic taint label
        for arg in fdef.args.args:
            state.assign(arg.arg, {"ARG_TAINT"}, fdef.lineno)
        prop = StmtTaint(self._im, self.defs, self.returns, max_depth=MAX_CALL_DEPTH - depth)
        state, _ = prop.run(fdef.body, state)
        # Collect return-value taints
        return_taint: Set[str] = set()
        for node in ast.walk(fdef):
            if isinstance(node, ast.Return) and node.value is not None:
                ret = ExprTaint(state, self._im, self.returns).eval(node.value)
                return_taint |= ret
        return return_taint


# ══════════════════════════════════════════════════════════════════════════════
# § 8  Validation detector
# ══════════════════════════════════════════════════════════════════════════════

class ValidationDetector:
    """
    Scans the AST for patterns that reduce exploitation risk by validating input:
      - isinstance / type guards
      - Regex match/fullmatch/search on tainted variables
      - Allowlist membership checks  (if x in ALLOWED_SET)
      - Length / range constraints   (0 < len(x) < 20)
      - Early return / raise on bad input (guard pattern)
    """

    def __init__(self, tree: ast.Module, tainted_vars: Set[str]) -> None:
        self._tree = tree
        self._tainted = tainted_vars
        self.validations: List[Tuple[int, str]] = []
        self._walk()

    def _walk(self) -> None:
        for node in ast.walk(self._tree):
            if isinstance(node, ast.If):
                self._check_if(node)
            elif isinstance(node, ast.Call):
                self._check_assert_call(node)

    def _check_if(self, node: ast.If) -> None:
        line = node.lineno
        test = node.test

        # isinstance(x, (int, float)) — type guard
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance":
            if test.args and isinstance(test.args[0], ast.Name) and test.args[0].id in self._tainted:
                self.validations.append((line, f"isinstance() type guard on '{test.args[0].id}'"))

        # re.match / re.fullmatch / re.search(pattern, tainted_var)
        if isinstance(test, ast.Call) and isinstance(test.func, ast.Attribute):
            if test.func.attr in ("match", "fullmatch", "search", "fullmatch"):
                if isinstance(test.func.value, ast.Name) and test.func.value.id == "re":
                    if test.args and len(test.args) >= 2:
                        if isinstance(test.args[1], ast.Name) and test.args[1].id in self._tainted:
                            self.validations.append((line, f"Regex validation on '{test.args[1].id}'"))

        # x in ALLOWED_SET — allowlist check
        if isinstance(test, ast.Compare):
            for op, comp in zip(test.ops, test.comparators):
                if isinstance(op, ast.In):
                    if isinstance(test.left, ast.Name) and test.left.id in self._tainted:
                        self.validations.append((line, f"Allowlist membership check on '{test.left.id}'"))

        # not in / not allowed — early exit guard
        # Check if body of if contains raise or return (guard pattern)
        has_guard_stmt = any(isinstance(s, (ast.Raise, ast.Return)) for s in node.body)
        if has_guard_stmt and self._test_involves_tainted(test):
            self.validations.append((line, "Guard pattern: validation failure raises/returns early"))

    def _check_assert_call(self, node: ast.Call) -> None:
        """assert validate(x) style."""
        if isinstance(node.func, ast.Name) and node.func.id in ("assert_", "validate", "check"):
            for arg in node.args:
                if isinstance(arg, ast.Name) and arg.id in self._tainted:
                    self.validations.append((node.lineno, f"Validation call on '{arg.id}'"))

    def _test_involves_tainted(self, test: ast.expr) -> bool:
        for node in ast.walk(test):
            if isinstance(node, ast.Name) and node.id in self._tainted:
                return True
        return False


# ══════════════════════════════════════════════════════════════════════════════
# § 9  Context-sensitive sink checker
# ══════════════════════════════════════════════════════════════════════════════

class SinkChecker:
    """
    For each Call node in the AST, determines whether it is a dangerous sink
    given the current taint state.  Logic is specific to each vulnerability type.
    """

    def __init__(
        self,
        vuln_norm: str,
        state:     TaintState,
        imports:   ImportRegistry,
        lines:     List[str],
    ) -> None:
        self._vt    = vuln_norm
        self._state = state
        self._im    = imports
        self._lines = lines
        self._eval  = ExprTaint(state, imports, {})
        self.findings: List[Tuple[int, str, str]] = []   # (line, description, severity)

    def scan(self, tree: ast.Module) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                self._check_call(node)

    def _check_call(self, n: ast.Call) -> None:
        vt = self._vt
        if "sql" in vt:
            self._sql_sink(n)
        if "command" in vt or "os_command" in vt:
            self._cmd_sink(n)
        if "xss" in vt or "cross_site" in vt:
            self._xss_sink(n)
        if "path" in vt or "traversal" in vt:
            self._path_sink(n)
        if "deserialization" in vt or "deserial" in vt:
            self._deser_sink(n)
        if "hardcoded" in vt or "secret" in vt or "credential" in vt:
            self._hardcoded_sink(n)
        if "weak_crypto" in vt or "cipher" in vt:
            self._weak_crypto_sink(n)

    # ── SQL injection ─────────────────────────────────────────────────────────
    def _sql_sink(self, n: ast.Call) -> None:
        func_name, obj_name, _ = self._func_parts(n)
        line = n.lineno

        if func_name not in ("execute", "executemany", "executescript", "raw", "rawQuery"):
            return

        if not n.args:
            return

        query_arg = n.args[0]
        query_taint = self._eval.eval(query_arg)
        # Remove TYPECAST labels — int()/float() make SQL injection impossible
        query_taint = {l for l in query_taint
                       if not (l.startswith("TYPECAST_int:") or
                               l.startswith("TYPECAST_float:") or
                               l.startswith("TYPECAST_bool:"))}

        # Case 1: second argument is a sequence of params → parameterised
        if len(n.args) >= 2:
            params_arg = n.args[1]
            # Check the query string contains placeholders
            placeholder = self._query_has_placeholder(query_arg)
            if placeholder:
                self.findings.append((line, "Parameterised SQL query (safe)", "safe"))
                return
            # Params present but no placeholder in query — suspicious
            if not query_taint:
                self.findings.append((line, "SQL execute with params but query appears static (safe)", "safe"))
                return

        # Case 2: single arg — must be a constant or have no user taint
        if not query_taint:
            self.findings.append((line, "SQL execute with static query string (safe)", "safe"))
            return

        # Tainted query with no parameterisation — DANGEROUS
        desc = f"SQL execute() with user-tainted query via {_label_desc(query_taint)}"
        self.findings.append((line, desc, "dangerous"))

    def _query_has_placeholder(self, node: ast.expr) -> bool:
        """Return True if the query string contains ?, %s, or :name placeholders."""
        src = self._unparse(node)
        return bool(re.search(r"\?|%s|%\([\w]+\)s|:\w+", src))

    # ── Command injection ─────────────────────────────────────────────────────
    def _cmd_sink(self, n: ast.Call) -> None:
        func_name, obj_name, full = self._func_parts(n)
        line = n.lineno
        mod = self._im.module_of(obj_name or "") or ""

        # os.system(tainted)
        if func_name == "system" and (obj_name in ("os",) or mod == "os"):
            if n.args and self._eval.eval(n.args[0]):
                self.findings.append((line, "os.system() with tainted argument (CRITICAL)", "dangerous"))
            return

        # os.popen(tainted)
        if func_name == "popen" and (obj_name in ("os",) or mod == "os"):
            if n.args and self._eval.eval(n.args[0]):
                self.findings.append((line, "os.popen() with tainted argument (CRITICAL)", "dangerous"))
            return

        # eval(tainted)
        if func_name == "eval" and obj_name is None:
            if n.args and self._eval.eval(n.args[0]):
                self.findings.append((line, "eval() with tainted argument (CRITICAL)", "dangerous"))
            return

        # subprocess.run / Popen / call / check_output
        if func_name in CMD_SUBPROCESS_SINKS and (obj_name in ("subprocess",) or mod == "subprocess"):
            shell = self._kw_is_true(n, "shell")
            if not n.args:
                return
            cmd_arg = n.args[0]
            cmd_taint = self._eval.eval(cmd_arg)

            if shell and cmd_taint:
                self.findings.append((line, f"subprocess.{func_name}(shell=True) with tainted command (CRITICAL)", "dangerous"))
            elif shell and isinstance(cmd_arg, ast.Constant):
                self.findings.append((line, f"subprocess.{func_name}(shell=True) with static command — watch for format injection", "safe"))
            elif not shell and isinstance(cmd_arg, ast.List):
                # List form — safe (no shell expansion)
                list_taint = self._eval.eval(cmd_arg)
                if list_taint:
                    self.findings.append((line, "subprocess with list args and tainted element — injection depends on element position", "safe"))
                else:
                    self.findings.append((line, "subprocess with list args and static command (safe)", "safe"))
            elif not shell and cmd_taint:
                self.findings.append((line, f"subprocess.{func_name}() with tainted arg but shell=False (safe from shell injection)", "safe"))

    # ── XSS ──────────────────────────────────────────────────────────────────
    def _xss_sink(self, n: ast.Call) -> None:
        func_name, obj_name, _ = self._func_parts(n)
        line = n.lineno
        # Markup(untrusted) → bypasses autoescaping
        if func_name == "Markup" and obj_name is None:
            if n.args and self._eval.eval(n.args[0]):
                self.findings.append((line, "Markup() wrapping user-tainted string bypasses Jinja2 autoescaping", "dangerous"))
        # render_template is safe (autoescape on by default)
        if func_name == "render_template":
            self.findings.append((line, "render_template() — Jinja2 autoescape active (safe)", "safe"))

    def _xss_assignment_scan(self, tree: ast.Module) -> None:
        """Check innerHTML / dangerouslySetInnerHTML assignments (not call nodes)."""
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Attribute) and target.attr == "innerHTML":
                        taint = self._eval.eval(node.value)
                        if taint:
                            self.findings.append((node.lineno, "innerHTML assigned with tainted data (XSS)", "dangerous"))
                        else:
                            self.findings.append((node.lineno, "innerHTML assigned with static data (safe)", "safe"))

    # ── Path traversal ────────────────────────────────────────────────────────
    def _path_sink(self, n: ast.Call) -> None:
        func_name, obj_name, _ = self._func_parts(n)
        line = n.lineno

        if func_name not in ("open", "send_file", "send_from_directory", "read_text", "write_text"):
            return

        if not n.args:
            return

        path_arg = n.args[0]
        path_taint = self._eval.eval(path_arg)

        if not path_taint:
            self.findings.append((line, f"{func_name}() with static path (safe)", "safe"))
            return

        # Check for path containment guards in the AST (realpath/resolve + startswith)
        # This requires broader context — mark as UNKNOWN for now, let evidence speak
        self.findings.append((line, f"{func_name}() with user-tainted path argument (potential traversal)", "dangerous"))

    # ── Insecure deserialization ──────────────────────────────────────────────
    def _deser_sink(self, n: ast.Call) -> None:
        func_name, obj_name, full = self._func_parts(n)
        line = n.lineno
        mod = self._im.module_of(obj_name or "") if obj_name else None

        # yaml.safe_load / yaml.safe_dump are always safe
        if func_name in ("safe_load", "safe_load_all", "safe_dump"):
            if obj_name == "yaml" or mod == "yaml":
                self.findings.append((line, f"yaml.{func_name}() — safe YAML parsing", "safe"))
                return

        for mod_name, dangerous_funcs in DESER_SINKS.items():
            if func_name not in dangerous_funcs:
                continue
            if obj_name == mod_name or mod == mod_name or (mod_name in (full or "")):
                # yaml.load without SafeLoader is dangerous even with static data
                if mod_name == "yaml" and func_name in ("load", "load_all"):
                    loader_kw = self._get_kw(n, "Loader")
                    if loader_kw is None:
                        self.findings.append((line, "yaml.load() without Loader= — always unsafe (use yaml.safe_load)", "dangerous"))
                        return
                    loader_val = self._unparse(loader_kw)
                    if "SafeLoader" in loader_val or "safe_load" in loader_val:
                        self.findings.append((line, "yaml.load(Loader=yaml.SafeLoader) — safe", "safe"))
                        return
                    self.findings.append((line, f"yaml.load() with unsafe Loader: {loader_val}", "dangerous"))
                    return

                # pickle/marshal/dill: always dangerous regardless of source
                if mod_name in ("pickle", "marshal", "dill", "cloudpickle", "jsonpickle"):
                    self.findings.append((line, f"{mod_name}.{func_name}() — inherently unsafe deserialization (CRITICAL)", "dangerous"))
                    return

                # For all others: dangerous if data comes from user input
                if n.args:
                    data_taint = self._eval.eval(n.args[0])
                    if data_taint:
                        self.findings.append((line, f"{mod_name}.{func_name}() deserializing user-tainted data (CRITICAL)", "dangerous"))
                    else:
                        self.findings.append((line, f"{mod_name}.{func_name}() deserializing static/file data — verify source", "safe"))
                return

    # ── Hardcoded secrets (these are assignment patterns, not calls) ──────────
    def _hardcoded_sink(self, n: ast.Call) -> None:
        pass  # handled in main via regex — calls don't reveal hardcoded secrets

    # ── Weak cryptography ─────────────────────────────────────────────────────
    def _weak_crypto_sink(self, n: ast.Call) -> None:
        func_name, obj_name, full = self._func_parts(n)
        line = n.lineno
        mod = self._im.module_of(obj_name or "") if obj_name else ""

        WEAK_HASH_FUNCS = {"md5", "sha1", "new"}
        WEAK_CIPHERS    = {"DES", "RC4", "Blowfish", "IDEA"}

        if func_name in WEAK_HASH_FUNCS or (obj_name and obj_name.lower() in ("md5", "sha1")):
            # Check context: password hashing vs checksum
            surrounding = self._surrounding_text(line, radius=3)
            if any(w in surrounding.lower() for w in ("password", "passwd", "secret", "auth", "credential")):
                self.findings.append((line, f"Weak hash ({func_name}) used near password-related code (CRITICAL)", "dangerous"))
            elif any(w in surrounding.lower() for w in ("checksum", "etag", "cache", "content", "digest", "fingerprint")):
                self.findings.append((line, f"Weak hash ({func_name}) used for non-security checksum (acceptable)", "safe"))
            else:
                self.findings.append((line, f"Weak hash function {func_name} — verify it is not security-critical", "safe"))

        if func_name == "new" and obj_name and obj_name.lower() in ("des", "rc4"):
            self.findings.append((line, f"Broken cipher {obj_name} in use (CRITICAL)", "dangerous"))

        # AES ECB mode
        if "ECB" in self._unparse(n):
            self.findings.append((line, "AES-ECB mode detected — no IV, deterministic, insecure", "dangerous"))

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _func_parts(self, n: ast.Call) -> Tuple[Optional[str], Optional[str], str]:
        if isinstance(n.func, ast.Name):
            return n.func.id, None, n.func.id
        if isinstance(n.func, ast.Attribute):
            attr = n.func.attr
            if isinstance(n.func.value, ast.Name):
                return attr, n.func.value.id, f"{n.func.value.id}.{attr}"
            return attr, None, attr
        return None, None, ""

    def _kw_is_true(self, n: ast.Call, kw: str) -> bool:
        for k in n.keywords:
            if k.arg == kw:
                return isinstance(k.value, ast.Constant) and k.value.value is True
        return False

    def _get_kw(self, n: ast.Call, kw: str) -> Optional[ast.expr]:
        for k in n.keywords:
            if k.arg == kw:
                return k.value
        return None

    def _unparse(self, node: ast.expr) -> str:
        try:
            return ast.unparse(node) if hasattr(ast, "unparse") else ""
        except Exception:
            return ""

    def _surrounding_text(self, line: int, radius: int) -> str:
        start = max(0, line - radius - 1)
        end   = min(len(self._lines), line + radius)
        return " ".join(self._lines[start:end])


# ══════════════════════════════════════════════════════════════════════════════
# § 10  Hardcoded secret scanner (AST-level, not regex-on-lines)
# ══════════════════════════════════════════════════════════════════════════════

_SECRET_NAMES_RE = re.compile(
    r"(password|passwd|pwd|secret|api_key|apikey|token|auth_key|"
    r"access_key|private_key|client_secret|webhook_secret|signing_key)",
    re.IGNORECASE,
)
_HIGH_ENTROPY_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_PEM_RE          = re.compile(r"-----BEGIN (RSA |EC |PRIVATE |PUBLIC )?KEY-----")


def scan_hardcoded_secrets(tree: ast.Module) -> List[Tuple[int, str, str]]:
    """
    Returns list of (line, description, severity) for hardcoded secrets.
    Uses AST-level analysis: checks assignment targets by name AND value entropy.
    """
    findings: List[Tuple[int, str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            value_str = ""
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                value_str = node.value.value
            if not value_str or len(value_str) < 6:
                continue
            for target in node.targets:
                name = ""
                if isinstance(target, ast.Name):
                    name = target.id
                elif isinstance(target, ast.Attribute):
                    name = target.attr
                if _SECRET_NAMES_RE.search(name):
                    if _PEM_RE.search(value_str):
                        findings.append((node.lineno, f"Hardcoded private key in '{name}'", "dangerous"))
                    elif _HIGH_ENTROPY_RE.search(value_str):
                        findings.append((node.lineno, f"Hardcoded high-entropy credential in '{name}'", "dangerous"))
                    elif len(value_str) >= 8:
                        findings.append((node.lineno, f"Possible hardcoded secret in '{name}'", "dangerous"))
    return findings


# ══════════════════════════════════════════════════════════════════════════════
# § 11  Path containment checker (structural AST analysis)
# ══════════════════════════════════════════════════════════════════════════════

def check_path_containment(tree: ast.Module, tainted_vars: Set[str]) -> List[Tuple[int, str]]:
    """
    Look for path containment patterns:
      - path.resolve() / os.path.realpath()  followed by
      - .startswith(base) or .is_relative_to(base)
    This indicates a proper traversal guard.
    """
    guards: List[Tuple[int, str]] = []
    resolve_lines: Set[int] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in ("resolve", "realpath", "abspath"):
                    resolve_lines.add(node.lineno)
                if node.func.attr in ("startswith", "is_relative_to"):
                    nearest = min((abs(node.lineno - r) for r in resolve_lines), default=999)
                    if nearest < 10:
                        guards.append((node.lineno, "Path containment: resolve() + startswith/is_relative_to detected"))
    return guards


# ══════════════════════════════════════════════════════════════════════════════
# § 12  Framework & decorator analyser
# ══════════════════════════════════════════════════════════════════════════════

@dataclass
class FrameworkInfo:
    auth_decorators:   List[Tuple[int, str]] = field(default_factory=list)
    orm_calls:         List[Tuple[int, str]] = field(default_factory=list)
    template_safe:     bool = False
    csrf_protected:    bool = False
    jinja2_autoescape: bool = False

def analyse_framework(tree: ast.Module, imports: ImportRegistry, target_line: int) -> FrameworkInfo:
    info = FrameworkInfo()

    # Jinja2 autoescape
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "autoescape":
            if isinstance(node.value, ast.Constant) and node.value.value:
                info.jinja2_autoescape = True

    # Detect render_template (Flask — autoescape by default)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == "render_template":
                info.template_safe = True
                break

    # CSRF protection
    src = ast.unparse(tree) if hasattr(ast, "unparse") else ""
    if any(kw in src for kw in ("csrf_token", "CSRFProtect", "@csrf_exempt" , "django.middleware.csrf")):
        info.csrf_protected = True

    # Auth decorators on the enclosing function
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", node.lineno + 200)
            if node.lineno <= target_line <= end:
                for dec in node.decorator_list:
                    dec_name = _decorator_name(dec)
                    if dec_name in AUTH_DECORATORS:
                        info.auth_decorators.append((node.lineno, dec_name))

    # ORM usage
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ORM_SAFE_METHODS:
                info.orm_calls.append((node.lineno, f".{node.func.attr}() ORM call"))

    return info


def _decorator_name(dec: ast.expr) -> str:
    if isinstance(dec, ast.Name):      return dec.id
    if isinstance(dec, ast.Attribute): return dec.attr
    if isinstance(dec, ast.Call):      return _decorator_name(dec.func)
    return ""


# ══════════════════════════════════════════════════════════════════════════════
# § 13  Confidence scorer & verdict engine
# ══════════════════════════════════════════════════════════════════════════════

def _score_verdict(
    dangerous_sinks:  List[Tuple[int, str, str]],
    safe_sinks:       List[Tuple[int, str, str]],
    validations:      List[Tuple[int, str]],
    taint_evidence:   List[Tuple[int, str]],
    has_auth:         bool,
    has_user_input:   bool,
    path_guards:      List[Tuple[int, str]],
    vuln_norm:        str,
    orm_safe_count:   int = 0,
) -> Tuple[str, float, str]:
    """Return (verdict_hint, confidence, summary)."""

    # Exclude ORM-only safe sinks from the count when a real dangerous sink also
    # exists — ORM usage elsewhere in the file doesn't protect a raw execute().
    real_safe = [s for s in safe_sinks if "ORM" not in s[1] and "orm" not in s[1].lower()]
    n_danger  = len(dangerous_sinks)
    n_safe    = len(real_safe)
    n_val     = len(validations)
    n_flow    = len(taint_evidence)

    # ── Always-dangerous sinks (no user-input requirement) ───────────────────
    always_dangerous_keywords = (
        "inherently unsafe", "yaml.load() without", "yaml.load() with unsafe",
    )
    unconditional = [s for s in dangerous_sinks
                     if any(kw in s[1] for kw in always_dangerous_keywords)]
    if unconditional and n_safe == 0:
        conf = min(0.92, DANGEROUS_CONFIDENCE_THRESHOLD + len(unconditional) * 0.03)
        return "DANGEROUS", conf, unconditional[0][1]

    # ── Short-circuit: clearly safe ──────────────────────────────────────────
    if n_danger == 0 and n_safe >= 1 and not has_user_input:
        return "SAFE", 0.91, "No dangerous sink reached and no user-controlled input detected"

    if n_danger == 0 and n_safe >= 2:
        return "SAFE", min(0.95, 0.88 + n_safe * 0.02), \
               f"{n_safe} safe patterns, no dangerous sink reachable"

    if n_danger == 0 and n_safe == 1:
        return "SAFE", 0.82, real_safe[0][1]

    if n_danger == 0 and len(safe_sinks) >= 1 and not has_user_input:
        # Only ORM safe sinks, no user input
        return "SAFE", 0.88, f"{len(safe_sinks)} safe pattern(s), no user-controlled input"

    # ── Path containment guard overrides dangerous path sink ──────────────────
    # Must be checked BEFORE the generic "dangerous taint flow" shortcuts so that
    # resolve() + startswith/is_relative_to patterns correctly downgrade verdict.
    if n_danger >= 1 and path_guards:
        return "UNKNOWN", 0.55, \
               "Path traversal sink detected but containment guard (resolve+startswith) found — verify guard is correct"

    # ── Short-circuit: clearly dangerous ─────────────────────────────────────
    if n_danger >= 1 and has_user_input and n_val == 0 and n_safe == 0 and n_flow >= 1:
        conf = min(0.94, DANGEROUS_CONFIDENCE_THRESHOLD + n_danger * 0.03 + n_flow * 0.01)
        summary = f"Tainted data flows to dangerous sink: {dangerous_sinks[0][1]}"
        if has_auth:
            conf -= 0.15
            summary += " | Auth-gated endpoint reduces exposure"
            if conf < DANGEROUS_CONFIDENCE_THRESHOLD:
                return "UNKNOWN", conf, summary
        return "DANGEROUS", conf, summary

    # With user input + dangerous sink + flow (even if some ORM safe hits exist)
    if n_danger >= 1 and has_user_input and n_val == 0 and n_flow >= 1:
        # Real dangerous sink confirmed taint path — ORM safe hits elsewhere irrelevant
        conf = min(0.91, DANGEROUS_CONFIDENCE_THRESHOLD + n_danger * 0.03)
        summary = f"Tainted data flows to dangerous sink: {dangerous_sinks[0][1]}"
        if has_auth:
            conf -= 0.15
            summary += " | Auth-gated endpoint reduces exposure"
            if conf < DANGEROUS_CONFIDENCE_THRESHOLD:
                return "UNKNOWN", conf, summary
        return "DANGEROUS", conf, summary

    if n_danger >= 1 and has_user_input and n_val == 0 and n_safe == 0:
        conf = DANGEROUS_CONFIDENCE_THRESHOLD - 0.05
        summary = f"Dangerous sink with user input but full taint path not confirmed: {dangerous_sinks[0][1]}"
        return "DANGEROUS", conf, summary

    # ── Mixed: validations reduce but don't eliminate risk ───────────────────
    if n_danger >= 1 and path_guards and n_val == 0:
        # Path containment guard found alongside a dangerous path sink — likely protected
        return "UNKNOWN", 0.55, \
               f"Path traversal sink detected but containment guard (resolve+startswith) present — verify guard is correct"

    if n_danger >= 1 and n_val >= 2:
        return "UNKNOWN", 0.52, \
               f"Dangerous sink present but {n_val} input validation(s) detected — manual review needed"

    if n_danger >= 1 and (n_safe >= 1 or n_val >= 1):
        return "UNKNOWN", 0.48, \
               f"Conflicting signals: {n_danger} dangerous, {n_safe} safe, {n_val} validations"

    if n_danger >= 1 and not has_user_input:
        return "UNKNOWN", 0.42, \
               f"Dangerous pattern but no user-controlled input detected in snippet"

    # ── Fallback ──────────────────────────────────────────────────────────────
    return "UNKNOWN", 0.35, "Insufficient evidence — deeper context required"


# ══════════════════════════════════════════════════════════════════════════════
# § 14  Utility helpers
# ══════════════════════════════════════════════════════════════════════════════

def _label_desc(labels: Set[str]) -> str:
    clean = [l.split(":")[-1].replace("_", " ").lower() for l in labels]
    return ", ".join(sorted(set(clean)))[:80]


def _normalise_vuln(vuln_type: str) -> str:
    return vuln_type.lower().replace("-", "_").replace(" ", "_")


NON_CODE_FILES: FrozenSet[str] = frozenset({
    "package-lock.json", "yarn.lock", "npm-shrinkwrap.json",
    "pipfile.lock", "poetry.lock", "gemfile.lock", "composer.lock",
    "requirements.txt.lock", "cargo.lock", "go.sum",
})
NON_CODE_EXTS: FrozenSet[str] = frozenset({
    ".min.js", ".min.css", ".map", ".lock", ".sum", ".mod",
})
TEST_INDICATORS: List[str] = [
    "def test_", "class Test", "pytest", "@pytest.mark",
    "unittest", "mock.", "MagicMock", "conftest", "fixtures",
]


# ══════════════════════════════════════════════════════════════════════════════
# § 15  Main entry point
# ══════════════════════════════════════════════════════════════════════════════

def analyze_code_patterns(
    code:        str,
    vuln_type:   str,
    file_path:   str = "",
    line_number: int = 0,
) -> StaticAnalysisResult:
    """
    Full multi-layer static analysis.

    Parameters
    ----------
    code        : source code snippet (or full file content)
    vuln_type   : e.g. "sql_injection", "xss", "command_injection", ...
    file_path   : path to the source file (optional, used for file-type guard)
    line_number : line of the suspected finding (for function scoping)

    Returns
    -------
    StaticAnalysisResult with verdict_hint, confidence, evidence, etc.
    """
    result = StaticAnalysisResult()

    if not code or not code.strip():
        result.summary = "No code provided"
        return result

    vuln_norm = _normalise_vuln(vuln_type)
    fname     = Path(file_path).name.lower() if file_path else ""
    lines     = code.splitlines()

    # ── Layer 1a: Non-code file guard ─────────────────────────────────────────
    if fname in NON_CODE_FILES or any(fname.endswith(e) for e in NON_CODE_EXTS):
        result.verdict_hint = "SAFE"
        result.confidence   = 0.97
        result.safe_patterns.append(f"Non-executable lock/manifest file: {fname}")
        result.summary      = "Lock/manifest file — pattern matches are scanner artefacts"
        return result

    # ── Layer 1b: Test/mock file guard ────────────────────────────────────────
    is_test = (
        any(fname.startswith(p) for p in ("test_", "tests/", "spec/"))
        or fname.endswith(("_test.py", "_spec.py", ".test.js", ".spec.js", "_spec.rb"))
        or sum(1 for t in TEST_INDICATORS if t.lower() in code.lower()) >= 3
    )
    if is_test:
        result.verdict_hint = "SAFE"
        result.confidence   = 0.90
        result.safe_patterns.append("Test/mock file — findings are not production-exploitable")
        result.summary      = "Test code: vulnerabilities in fixtures carry no production risk"
        return result

    # ── Layer 1c: Minified / binary guard ─────────────────────────────────────
    avg_line_len = sum(len(l) for l in lines) / max(len(lines), 1)
    if avg_line_len > 500 and len(lines) < 20:
        result.verdict_hint = "SAFE"
        result.confidence   = 0.85
        result.safe_patterns.append("Minified/generated code — static analysis unreliable")
        result.summary      = "Minified code — false positive risk is high"
        return result

    # ── Layer 2: Parse AST ────────────────────────────────────────────────────
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        # Not Python — fall back to fast regex-only checks
        result.summary = f"Cannot parse AST ({exc}) — limited analysis only"
        _fast_regex_fallback(code, vuln_norm, lines, result)
        return result

    # ── Layer 3: Import resolution + call graph ───────────────────────────────
    imports    = ImportRegistry(tree)
    call_graph = CallGraph(tree, imports)
    call_graph.compute_returns(vuln_norm)

    # ── Layer 4: Taint propagation ────────────────────────────────────────────
    initial_state = TaintState()
    propagator    = StmtTaint(imports, call_graph.defs, call_graph.returns)
    final_state, taint_evidence = propagator.run(tree.body, initial_state)

    tainted_vars: Set[str] = {name for name, _ in final_state.all_tainted_vars()}
    has_user_input = bool(tainted_vars)

    for line_no, desc in taint_evidence[:5]:
        result.evidence.append((line_no, desc))

    # ── Layer 5: Sink checking ────────────────────────────────────────────────
    sink_checker = SinkChecker(vuln_norm, final_state, imports, lines)
    sink_checker.scan(tree)

    # XSS assignment scan (innerHTML etc.)
    if "xss" in vuln_norm or "cross_site" in vuln_norm:
        sink_checker._xss_assignment_scan(tree)

    dangerous_sinks = [(l, d, s) for l, d, s in sink_checker.findings if s == "dangerous"]
    safe_sinks      = [(l, d, s) for l, d, s in sink_checker.findings if s == "safe"]

    for l, d, _ in dangerous_sinks:
        result.dangerous_patterns.append(f"Line {l}: {d}")
        result.evidence.append((l, d))
    for l, d, _ in safe_sinks:
        result.safe_patterns.append(f"Line {l}: {d}")

    # Hardcoded secrets (AST-level)
    if "hardcoded" in vuln_norm or "secret" in vuln_norm or "credential" in vuln_norm:
        secret_findings = scan_hardcoded_secrets(tree)
        for l, d, sev in secret_findings:
            if sev == "dangerous":
                result.dangerous_patterns.append(f"Line {l}: {d}")
                result.evidence.append((l, d))
            else:
                result.safe_patterns.append(f"Line {l}: {d}")
        dangerous_sinks.extend([(l, d, sev) for l, d, sev in secret_findings if sev == "dangerous"])
        safe_sinks.extend([(l, d, sev) for l, d, sev in secret_findings if sev == "safe"])

    # ── Layer 6: Validation detection ─────────────────────────────────────────
    val_detector = ValidationDetector(tree, tainted_vars)
    for l, d in val_detector.validations:
        result.safe_patterns.append(f"Line {l}: {d}")
        result.evidence.append((l, d))

    # ── Layer 6b: Path containment guards ─────────────────────────────────────
    path_guards: List[Tuple[int, str]] = []
    if "path" in vuln_norm or "traversal" in vuln_norm:
        path_guards = check_path_containment(tree, tainted_vars)
        for l, d in path_guards:
            result.safe_patterns.append(f"Line {l}: {d}")
            if dangerous_sinks:  # containment guard neutralises the finding
                safe_sinks.append((l, d, "safe"))

    # ── Layer 7: Framework / auth analysis ────────────────────────────────────
    fw = analyse_framework(tree, imports, line_number or 1)
    has_auth = bool(fw.auth_decorators)

    if fw.auth_decorators:
        for l, d in fw.auth_decorators:
            result.safe_patterns.append(f"Line {l}: Auth decorator @{d} — endpoint requires authentication")
    if fw.template_safe:
        result.safe_patterns.append("Flask render_template() — Jinja2 autoescaping active (XSS-safe)")
    if fw.orm_calls and ("sql" in vuln_norm):
        for l, d in fw.orm_calls[:3]:
            result.safe_patterns.append(f"Line {l}: {d} (ORM — safe from SQL injection)")
        safe_sinks.extend([(l, d, "safe") for l, d in fw.orm_calls[:3]])

    # ── Build data_flow description ───────────────────────────────────────────
    if has_user_input and dangerous_sinks:
        sources = [desc for _, desc in taint_evidence[:2]] or ["user input"]
        sinks   = [d for _, d, _ in dangerous_sinks[:2]]
        result.data_flow = f"{', '.join(sources)[:60]} → {', '.join(sinks)[:80]}"
    elif has_user_input and safe_sinks:
        result.data_flow = f"User input present, protected by: {safe_sinks[0][1][:80]}"
    elif dangerous_sinks and not has_user_input:
        result.data_flow = "Dangerous sink detected but no user-controlled source visible in snippet"

    # ── Layer 8: Verdict ──────────────────────────────────────────────────────
    # Count ORM-only safe sinks so scorer can distinguish them from real protections
    orm_safe_count = sum(1 for _, d, _ in safe_sinks if "ORM" in d or "orm" in d.lower())

    verdict, conf, summary = _score_verdict(
        dangerous_sinks  = dangerous_sinks,
        safe_sinks       = safe_sinks,
        validations      = val_detector.validations,
        taint_evidence   = taint_evidence,
        has_auth         = has_auth,
        has_user_input   = has_user_input,
        path_guards      = path_guards,
        vuln_norm        = vuln_norm,
        orm_safe_count   = orm_safe_count,
    )

    result.verdict_hint = verdict
    result.confidence   = conf
    result.summary      = summary

    log.debug(
        "[StaticAnalyzer] file=%s vuln=%s verdict=%s conf=%.2f "
        "tainted_vars=%d dangerous=%d safe=%d validations=%d",
        fname or "?", vuln_norm, verdict, conf,
        len(tainted_vars), len(dangerous_sinks), len(safe_sinks), len(val_detector.validations),
    )
    return result


# ══════════════════════════════════════════════════════════════════════════════
# § 16  Fast regex fallback for non-Python or unparseable code
# ══════════════════════════════════════════════════════════════════════════════

_FALLBACK_DANGEROUS: Dict[str, List[Tuple[str, str]]] = {
    "sql_injection": [
        (r'execute\s*\(\s*f["\']',            "f-string SQL execute (CRITICAL)"),
        (r'execute\s*\(.*["\'\s]\+\s*\w',     "String concatenation in SQL execute"),
        (r'execute\s*\(.*\.format\s*\(',       ".format() in SQL execute"),
        (r'cursor\.execute\s*\(".*"\s*\+',     "Concatenation in cursor.execute()"),
    ],
    "xss": [
        (r'innerHTML\s*=\s*(?!.*DOMPurify)',   "innerHTML without sanitizer"),
        (r'document\.write\s*\(',              "document.write()"),
        (r'dangerouslySetInnerHTML',           "React dangerouslySetInnerHTML"),
        (r'\|\s*safe\b',                       "Jinja2 |safe filter (bypasses escape)"),
    ],
    "command_injection": [
        (r'os\.system\s*\(',                   "os.system()"),
        (r'shell\s*=\s*True',                  "subprocess shell=True"),
        (r'os\.popen\s*\(',                    "os.popen()"),
        (r'\beval\s*\(',                       "eval()"),
    ],
    "path_traversal": [
        (r'open\s*\(.*request\.',              "open() with request data"),
        (r'send_file\s*\(\s*\w',              "send_file() with variable"),
    ],
    "insecure_deserialization": [
        (r'pickle\.loads?\s*\(',              "pickle.load/loads"),
        (r'yaml\.load\s*\([^,)]+\)',          "yaml.load without Loader"),
        (r'marshal\.loads?\s*\(',             "marshal.load"),
    ],
}
_FALLBACK_SAFE: Dict[str, List[Tuple[str, str]]] = {
    "sql_injection": [
        (r'cursor\.execute\s*\([^,]+,\s*[\(\[]', "Parameterised execute()"),
        (r'\.filter\s*\(',                        "ORM .filter()"),
        (r'objects\.(filter|get)\s*\(',           "Django ORM (safe)"),
    ],
    "xss": [
        (r'html\.escape\s*\(',                  "html.escape()"),
        (r'bleach\.clean\s*\(',                 "bleach.clean()"),
        (r'render_template\s*\(',               "Flask render_template (autoescape)"),
    ],
    "command_injection": [
        (r'subprocess\.\w+\s*\(\s*\[',          "subprocess with list args"),
        (r'shell\s*=\s*False',                   "shell=False"),
        (r'shlex\.quote\s*\(',                   "shlex.quote()"),
    ],
}

def _fast_regex_fallback(code: str, vuln_norm: str, lines: List[str], result: StaticAnalysisResult) -> None:
    """Regex-only analysis when AST parsing fails (e.g., non-Python code)."""
    for cat, patterns in _FALLBACK_DANGEROUS.items():
        if cat not in vuln_norm:
            continue
        for pattern, desc in patterns:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line, re.IGNORECASE):
                    result.dangerous_patterns.append(f"Line {i}: {desc}")
                    result.evidence.append((i, desc))
    for cat, patterns in _FALLBACK_SAFE.items():
        if cat not in vuln_norm:
            continue
        for pattern, desc in patterns:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line, re.IGNORECASE):
                    result.safe_patterns.append(f"Line {i}: {desc}")

    n_d = len(result.dangerous_patterns)
    n_s = len(result.safe_patterns)
    if n_d > 0 and n_s == 0:
        result.verdict_hint = "DANGEROUS"
        result.confidence   = 0.70   # lower — no AST analysis
        result.summary      = f"Regex fallback: {n_d} dangerous pattern(s) detected"
    elif n_s > 0 and n_d == 0:
        result.verdict_hint = "SAFE"
        result.confidence   = 0.75
        result.summary      = f"Regex fallback: {n_s} safe pattern(s) detected"
    else:
        result.verdict_hint = "UNKNOWN"
        result.confidence   = 0.35
        result.summary      = "Regex fallback: mixed or inconclusive signals"


# ══════════════════════════════════════════════════════════════════════════════
# § 17  File context expander (unchanged API)
# ══════════════════════════════════════════════════════════════════════════════

def expand_file_context(
    file_path:      str,
    line_number:    int,
    context_lines:  int = 150,
    stored_context: str = "",
) -> str:
    """
    Read up to `context_lines` lines around the finding from the actual source file.
    Falls back to stored_context if file is not readable.
    Returns the expanded context string (up to ~15,000 chars).
    """
    if not file_path:
        return stored_context
    try:
        p = Path(file_path)
        if not p.exists() or not p.is_file():
            return stored_context
        if p.stat().st_size > 2_000_000:
            return stored_context

        content   = p.read_text(encoding="utf-8", errors="ignore")
        all_lines = content.splitlines()
        idx       = max(0, (line_number or 1) - 1)

        if str(p).endswith(".py"):
            try:
                tree = ast.parse(content)
                best_start = best_end = None
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        s = node.lineno - 1
                        e = getattr(node, "end_lineno", s + 200)
                        if s <= idx <= e:
                            if best_start is None or (e - s) < (best_end - best_start):
                                best_start, best_end = s, e
                if best_start is not None and (best_end - best_start) <= 300:
                    imports_end = 0
                    for i, line in enumerate(all_lines[:50]):
                        if line.startswith(("import ", "from ")):
                            imports_end = i
                    import_block = "\n".join(all_lines[: imports_end + 1]) if imports_end else ""
                    func_block   = "\n".join(all_lines[best_start : best_end + 1])
                    combined = (f"{import_block}\n\n# … (imports above) …\n\n{func_block}"
                                if import_block else func_block)
                    if len(combined) <= 15_000:
                        return combined
            except Exception:
                pass

        start = max(0, idx - context_lines)
        end   = min(len(all_lines) - 1, idx + context_lines)
        return "\n".join(all_lines[start : end + 1])

    except Exception as exc:
        log.debug("[StaticAnalyzer] expand_file_context failed for %s: %s", file_path, exc)
        return stored_context