"""
Cross-File Taint Analysis Engine for OWASPGuard.

Tracks user-controlled data from HTTP entry-points (Flask/Django/FastAPI routes)
through function calls across multiple files until it reaches a dangerous sink,
or is verified to be sanitized.

Architecture:
  1. Discovery   — walk project, build import graph + function index
  2. Entry Points — tag all route handler functions as taint sources
  3. Propagation  — follow call chains across files, tracking tainted args
  4. Sink Check   — when tainted data reaches a sink, emit a finding with
                    the full call chain attached as `call_chain`

Usage:
    engine = CrossFileTaintEngine(project_root)
    findings = engine.analyze()   # returns List[Dict]
"""

from __future__ import annotations

import ast
import logging
import re
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

log = logging.getLogger(__name__)

# ── Configuration ─────────────────────────────────────────────────────────────
MAX_DEPTH       = 6      # maximum call-chain hops to follow
MAX_FILES       = 150    # stop after indexing this many source files
MAX_FILE_CHARS  = 120_000
SKIP_DIRS = {
    "node_modules", ".git", "venv", ".venv", "__pycache__",
    "dist", "build", ".tox", "site-packages", "migrations",
    "test", "tests", "__tests__", "fixtures", "mock", "mocks",
}
SOURCE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx"}

# ── Taint Sources (HTTP entry-point decorators / param types) ─────────────────
ROUTE_DECORATORS = {
    # Flask / Flask-RESTful / Quart
    "app.route", "blueprint.route", "bp.route",
    "app.get", "app.post", "app.put", "app.delete", "app.patch",
    # FastAPI / APIRouter
    "router.get", "router.post", "router.put", "router.delete", "router.patch",
    "app.get", "app.post",
    # Django
    "api_view",
}

TAINT_SOURCES_PY = {
    # Flask
    "request.args", "request.form", "request.json", "request.data",
    "request.get_json", "request.files", "request.cookies",
    "request.headers", "request.values", "request.stream",
    # Django
    "request.GET", "request.POST", "request.body", "request.FILES",
    "request.COOKIES", "request.META",
    # FastAPI
    "Query", "Form", "Body", "File", "Header", "Cookie", "Path",
    # Generic
    "input(", "sys.argv", "os.environ.get", "os.getenv",
}

# ── Dangerous Sinks ───────────────────────────────────────────────────────────
SINKS_PY: Dict[str, Tuple[str, str, str]] = {
    # name: (vuln_type, owasp_category, severity)
    "execute":              ("sql_injection",          "A03", "CRITICAL"),
    "executemany":          ("sql_injection",          "A03", "CRITICAL"),
    "raw":                  ("sql_injection",          "A03", "HIGH"),
    "extra":                ("sql_injection",          "A03", "HIGH"),
    "os.system":            ("command_injection",      "A03", "CRITICAL"),
    "os.popen":             ("command_injection",      "A03", "CRITICAL"),
    "subprocess.call":      ("command_injection",      "A03", "HIGH"),
    "subprocess.run":       ("command_injection",      "A03", "HIGH"),
    "subprocess.Popen":     ("command_injection",      "A03", "HIGH"),
    "eval":                 ("code_injection",         "A03", "CRITICAL"),
    "exec":                 ("code_injection",         "A03", "CRITICAL"),
    "compile":              ("code_injection",         "A03", "HIGH"),
    "render_template_string": ("ssti",                "A03", "CRITICAL"),
    "pickle.loads":         ("unsafe_deserialization", "A08", "CRITICAL"),
    "pickle.load":          ("unsafe_deserialization", "A08", "CRITICAL"),
    "yaml.load":            ("unsafe_deserialization", "A08", "HIGH"),
    "dill.loads":           ("unsafe_deserialization", "A08", "CRITICAL"),
    "jsonpickle.decode":    ("unsafe_deserialization", "A08", "HIGH"),
    "marshal.loads":        ("unsafe_deserialization", "A08", "CRITICAL"),
    "open":                 ("path_traversal",         "A01", "HIGH"),
    "send_file":            ("path_traversal",         "A01", "HIGH"),
    "send_from_directory":  ("path_traversal",         "A01", "HIGH"),
    "requests.get":         ("ssrf",                  "A10", "HIGH"),
    "requests.post":        ("ssrf",                  "A10", "HIGH"),
    "requests.put":         ("ssrf",                  "A10", "HIGH"),
    "requests.delete":      ("ssrf",                  "A10", "HIGH"),
    "httpx.get":            ("ssrf",                  "A10", "HIGH"),
    "httpx.post":           ("ssrf",                  "A10", "HIGH"),
    "urllib.request.urlopen": ("ssrf",                "A10", "HIGH"),
    "urllib.urlopen":       ("ssrf",                  "A10", "HIGH"),
}

SANITIZERS_PY = {
    "escape", "html.escape", "markupsafe.escape", "bleach.clean",
    "shlex.quote", "pipes.quote",
    "os.path.basename", "os.path.realpath", "os.path.abspath", "secure_filename",
    "validate", "sanitize", "clean", "parameterize",
    "int(", "float(", "bool(",   # type-casting is a form of sanitization
}


# ═══════════════════════════════════════════════════════════════════════════════
# Data structures
# ═══════════════════════════════════════════════════════════════════════════════

class FunctionNode:
    """Represents a function definition in the project."""
    def __init__(self, name: str, file_path: str, start_line: int, end_line: int,
                 body: str, is_route: bool = False):
        self.name = name
        self.file_path = file_path
        self.start_line = start_line
        self.end_line = end_line
        self.body = body
        self.is_route = is_route
        self.calls: List[str] = []          # function names this function calls
        self.tainted_params: Set[str] = set()  # param names that carry taint


class ProjectIndex:
    """Index of all functions, imports, and call relationships in a project."""
    def __init__(self):
        # key: "module.FuncName" or just "FuncName"
        self.functions: Dict[str, FunctionNode] = {}
        # file_path → {local_name: resolved_module}
        self.imports: Dict[str, Dict[str, str]] = {}
        # file_path → [FunctionNode] (route handlers)
        self.routes: Dict[str, List[FunctionNode]] = {}


# ═══════════════════════════════════════════════════════════════════════════════
# Engine
# ═══════════════════════════════════════════════════════════════════════════════

class CrossFileTaintEngine:
    """
    Project-wide cross-file taint analysis.

    Call `analyze()` to get findings with full call_chain attached.
    """

    def __init__(self, project_root: str, max_files: int = MAX_FILES):
        self.project_root = Path(project_root)
        self.max_files = max_files
        self.index = ProjectIndex()
        self._visited_calls: Set[Tuple[str, str]] = set()  # (func_key, taint_sig)

    # ── Public entry ──────────────────────────────────────────────────────────

    def analyze(self) -> List[Dict]:
        """Build project index, then trace taint paths. Returns findings list."""
        log.info("[XFile] Building project index for %s", self.project_root)
        self._build_index()

        route_count = sum(len(v) for v in self.index.routes.values())
        func_count = len(self.index.functions)
        log.info("[XFile] Index ready: %d functions across project, %d route handlers",
                 func_count, route_count)

        findings: List[Dict] = []
        for file_path, route_fns in self.index.routes.items():
            for fn in route_fns:
                chain: List[Dict] = []
                self._visited_calls.clear()
                self._trace_function(fn, tainted_vars=set(fn.tainted_params),
                                     depth=0, chain=chain, findings=findings,
                                     origin_file=file_path)

        log.info("[XFile] Cross-file taint analysis complete: %d findings", len(findings))
        return findings

    # ── Index building ────────────────────────────────────────────────────────

    def _build_index(self):
        files_indexed = 0
        for path in sorted(self.project_root.rglob("*")):
            if files_indexed >= self.max_files:
                break
            if not path.is_file() or path.suffix not in SOURCE_EXTS:
                continue
            if any(d in path.parts for d in SKIP_DIRS):
                continue
            if path.suffix == ".py":
                self._index_python_file(path)
                files_indexed += 1

    def _index_python_file(self, path: Path):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_CHARS]
        except Exception:
            return

        try:
            tree = ast.parse(text, filename=str(path))
        except SyntaxError:
            return

        # Parse imports
        import_map: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    key = alias.asname or alias.name.split(".")[0]
                    import_map[key] = alias.name
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for alias in node.names:
                    key = alias.asname or alias.name
                    import_map[key] = f"{mod}.{alias.name}" if mod else alias.name

        self.index.imports[str(path)] = import_map
        lines = text.split("\n")

        # Index all top-level and class-level function definitions
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            start = node.lineno
            end = getattr(node, "end_lineno", start + 50)
            body = "\n".join(lines[start - 1:end])

            is_route = self._has_route_decorator(node)
            fn_node = FunctionNode(
                name=node.name,
                file_path=str(path),
                start_line=start,
                end_line=end,
                body=body,
                is_route=is_route,
            )

            # Collect param names as initial taint candidates for route handlers
            if is_route:
                for arg in node.args.args:
                    fn_node.tainted_params.add(arg.arg)
                # Also pre-taint any request.* assignments in body
                fn_node.tainted_params.update(
                    self._find_tainted_assignments(body)
                )

            # Collect outbound calls
            fn_node.calls = self._extract_calls(node)

            key = f"{path}::{node.name}"
            self.index.functions[key] = fn_node

            # Also index by bare name (for call resolution)
            bare_key = node.name
            if bare_key not in self.index.functions:
                self.index.functions[bare_key] = fn_node

            if is_route:
                self.index.routes.setdefault(str(path), []).append(fn_node)

    def _has_route_decorator(self, node: ast.FunctionDef) -> bool:
        for dec in node.decorator_list:
            dec_str = self._ast_to_str(dec)
            for pat in ROUTE_DECORATORS:
                if pat in dec_str:
                    return True
            # Also match plain @route, @get, @post patterns
            if isinstance(dec, ast.Attribute) and dec.attr in {
                "route", "get", "post", "put", "delete", "patch"
            }:
                return True
        return False

    def _ast_to_str(self, node: ast.expr) -> str:
        try:
            return ast.unparse(node)
        except Exception:
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                return f"{self._ast_to_str(node.value)}.{node.attr}"
            return ""

    def _find_tainted_assignments(self, body: str) -> Set[str]:
        """Find variable names assigned from taint sources in a function body."""
        tainted: Set[str] = set()
        for src in TAINT_SOURCES_PY:
            # e.g.  user_id = request.args.get("id")
            for m in re.finditer(
                rf"(\w+)\s*=\s*.*{re.escape(src)}", body
            ):
                tainted.add(m.group(1))
        return tainted

    def _extract_calls(self, fn_node: ast.FunctionDef) -> List[str]:
        """Extract names of all functions called within this function."""
        calls = []
        for node in ast.walk(fn_node):
            if isinstance(node, ast.Call):
                name = self._get_call_name(node)
                if name:
                    calls.append(name)
        return calls

    def _get_call_name(self, node: ast.Call) -> Optional[str]:
        if isinstance(node.func, ast.Name):
            return node.func.id
        if isinstance(node.func, ast.Attribute):
            try:
                return ast.unparse(node.func)
            except Exception:
                parts = []
                cur = node.func
                while isinstance(cur, ast.Attribute):
                    parts.append(cur.attr)
                    cur = cur.value
                if isinstance(cur, ast.Name):
                    parts.append(cur.id)
                return ".".join(reversed(parts))
        return None

    # ── Taint propagation ─────────────────────────────────────────────────────

    def _trace_function(self, fn: FunctionNode, tainted_vars: Set[str],
                        depth: int, chain: List[Dict],
                        findings: List[Dict], origin_file: str):
        if depth > MAX_DEPTH:
            return

        call_sig = (f"{fn.file_path}::{fn.name}", frozenset(tainted_vars))
        if call_sig in self._visited_calls:
            return
        self._visited_calls.add(call_sig)

        chain_entry = {
            "file": fn.file_path,
            "function": fn.name,
            "line": fn.start_line,
        }
        chain = chain + [chain_entry]

        # ── Check for sinks in this function body ─────────────────────────────
        body_lower = fn.body.lower()
        lines = fn.body.split("\n")

        for line_offset, line in enumerate(lines):
            line_stripped = line.strip()
            if line_stripped.startswith("#"):
                continue

            # Check if line contains a sink
            for sink_name, (vuln_type, owasp, severity) in SINKS_PY.items():
                if sink_name not in line:
                    continue

                # Check if any tainted var appears on the same line
                taint_on_line = any(
                    re.search(rf"\b{re.escape(tv)}\b", line)
                    for tv in tainted_vars
                ) or any(
                    src_pat in line for src_pat in TAINT_SOURCES_PY
                )

                if not taint_on_line:
                    continue

                # Check sanitization
                if any(san in line for san in SANITIZERS_PY):
                    continue

                # yaml.load with SafeLoader is fine
                if sink_name == "yaml.load" and "SafeLoader" in line:
                    continue

                abs_line = fn.start_line + line_offset
                findings.append(self._make_finding(
                    vuln_type=vuln_type,
                    owasp=owasp,
                    severity=severity,
                    file_path=fn.file_path,
                    line_number=abs_line,
                    line_content=line_stripped,
                    sink=sink_name,
                    call_chain=chain,
                    tainted_vars=list(tainted_vars),
                ))
                break  # one finding per line

        # ── Propagate taint to called functions ───────────────────────────────
        new_tainted = tainted_vars | self._find_tainted_assignments(fn.body)

        for call_name in fn.calls:
            # Resolve to a FunctionNode
            target = self._resolve_call(call_name, fn.file_path)
            if target is None:
                continue
            # Pass taint to target, marking all its params as potentially tainted
            target.tainted_params.update(new_tainted)
            self._trace_function(target, new_tainted, depth + 1,
                                  chain, findings, origin_file)

    def _resolve_call(self, call_name: str, caller_file: str) -> Optional[FunctionNode]:
        """Try to resolve a call name to a FunctionNode in the index."""
        # Try bare name first (local function)
        key_bare = call_name
        if key_bare in self.index.functions:
            return self.index.functions[key_bare]

        # Try caller_file::call_name
        key_local = f"{caller_file}::{call_name}"
        if key_local in self.index.functions:
            return self.index.functions[key_local]

        # Try resolving through import map
        imp_map = self.index.imports.get(caller_file, {})
        # call_name might be "module.func" or just "func"
        parts = call_name.split(".")
        if len(parts) >= 2:
            alias, func = parts[0], parts[-1]
            resolved_mod = imp_map.get(alias, "")
            if resolved_mod:
                # Try to find the file
                mod_path = self._module_to_file(resolved_mod, caller_file)
                if mod_path:
                    key = f"{mod_path}::{func}"
                    if key in self.index.functions:
                        return self.index.functions[key]

        return None

    def _module_to_file(self, module: str, caller_file: str) -> Optional[str]:
        """Convert a module dotted path to an absolute file path."""
        rel_path = module.replace(".", "/")
        candidates = [
            self.project_root / f"{rel_path}.py",
            self.project_root / rel_path / "__init__.py",
            Path(caller_file).parent / f"{rel_path}.py",
            Path(caller_file).parent / f"{module.split('.')[-1]}.py",
        ]
        for c in candidates:
            if c.exists():
                return str(c)
        return None

    # ── Finding builder ───────────────────────────────────────────────────────

    def _make_finding(self, vuln_type: str, owasp: str, severity: str,
                      file_path: str, line_number: int, line_content: str,
                      sink: str, call_chain: List[Dict],
                      tainted_vars: List[str]) -> Dict:
        chain_str = " → ".join(
            f"{c['function']}() [{Path(c['file']).name}:{c['line']}]"
            for c in call_chain
        )
        description = (
            f"Cross-file taint: user-controlled data flows to `{sink}` "
            f"via {len(call_chain)}-hop call chain: {chain_str}"
        )
        return {
            "rule_id":        f"XFILE-{vuln_type.upper()}-{line_number}",
            "type":           vuln_type,
            "vuln_type":      vuln_type,
            "severity":       severity,
            "line_number":    line_number,
            "line_content":   line_content,
            "file_path":      file_path,
            "owasp_category": owasp,
            "owasp_category_full": f"{owasp}:2021 - Injection",
            "description":    description,
            "recommendation": _get_recommendation(vuln_type),
            "confidence":     "high",
            "exploitability": "high",
            "scan_type":      "XFILE_TAINT",
            "call_chain":     call_chain,
            "tainted_vars":   tainted_vars,
            # Attach full chain as context_window for AI analysis
            "context_window": f"# Cross-File Call Chain\n{chain_str}\n\n"
                              f"# Vulnerable Line\n{line_content}",
        }


def _get_recommendation(vuln_type: str) -> str:
    recs = {
        "sql_injection":          "Use parameterized queries / ORM instead of string formatting",
        "command_injection":      "Use subprocess with list args and shell=False; use shlex.quote()",
        "code_injection":         "Never pass user-controlled data to eval() or exec()",
        "ssti":                   "Use render_template() with static template files, not render_template_string()",
        "unsafe_deserialization": "Use json.loads() or yaml.safe_load() instead of pickle/yaml.load",
        "path_traversal":         "Use os.path.basename() and verify path stays within allowed directory",
        "ssrf":                   "Validate and allowlist URLs; block internal IP ranges",
    }
    return recs.get(vuln_type, "Sanitize user input before use in sensitive operations")


# ── Convenience wrapper for orchestrator ─────────────────────────────────────

def run_cross_file_taint(project_root: str, max_files: int = MAX_FILES) -> List[Dict]:
    """Run cross-file taint analysis and return findings."""
    try:
        engine = CrossFileTaintEngine(project_root, max_files=max_files)
        return engine.analyze()
    except Exception as exc:
        log.warning("[XFile] Analysis failed: %s", exc)
        return []
