"""
Deep Context Exploitability Engine  (v2 — Ollama-powered, real-time)

Architecture
============
1. Detects finding type: SAST vs SCA.
2. For SAST — walks from snippet → full function → cross-file imports (depth ≤ 3).
3. For SCA  — searches the project for import/require/use of the vulnerable package.
4. After each exploration step, streams a SSE-ready dict back to the caller.
5. For the final verdict, calls Ollama (phi3:mini) with all accumulated context.
   This is the step that gives real "thinking time" — the LLM call takes 5-30 s.
6. Falls back to heuristic verdict if Ollama is unavailable.

Every generator step has shape:
    {
        "type":    "thinking"|"file"|"snippet"|"search"|"verdict"|"error",
        "target":  str,       # filename / function name / label
        "summary": str,       # human-readable sentence
        "content": str,       # code excerpt or verdict JSON
        "stats":   {"files": N, "searches": N},
    }
"""

from __future__ import annotations

import ast
import json
import logging
import re
import time
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

log = logging.getLogger(__name__)

# ─── Limits ─────────────────────────────────────────────────────────────────
MAX_DEPTH       = 3
MAX_FILES       = 8
MAX_FILE_CHARS  = 80_000
MAX_FUNC_CHARS  = 5_000
CONTEXT_LINES   = 8          # lines around vulnerable line

# ─── Patterns ────────────────────────────────────────────────────────────────
_TRAINING_SIGNALS = [
    r",\s*\{\}\s*,\s*[01]\s*\)",
    r"TrainingData(?:Generator)?",
    r"generate_all_examples",
    r"VULNERABLE_EXAMPLES\s*=",
    r"SAFE_EXAMPLES\s*=",
]

_SAFE_PATTERNS = {
    "parameterized query":      [r"%s", r"\?", r"prepared", r"execute\(.*,\s*\("],
    "Django/SQLAlchemy ORM":    [r"\.filter\(", r"\.objects\.", r"session\.query"],
    "input validation":         [r"validate\(", r"sanitize\(", r"escape\(", r"clean\("],
    "authentication guard":     [r"login_required", r"@authenticate", r"require_auth"],
}

_DANGER_PATTERNS = {
    "string concat in SQL":     [r"execute\(.*\+", r"query\s*=.*\+"],
    "shell=True":               [r"shell\s*=\s*True"],
    "eval/exec of user input":  [r"eval\s*\(", r"exec\s*\("],
    "direct user input":        [r"request\.", r"args\[", r"form\[", r"stdin"],
    "unprepared SQL":           [r'f[\'"].*SELECT', r'f["\'].*INSERT', r'f["\'].*UPDATE'],
}


# ═══════════════════════════════════════════════════════════════════════════════
# Ollama helpers
# ═══════════════════════════════════════════════════════════════════════════════

def _ollama_available() -> bool:
    try:
        import ollama as _ol
        _ol.list()
        return True
    except Exception:
        return False


def _call_ollama_stream(prompt: str, model: str = "phi3:mini") -> Iterator[str]:
    """
    Stream tokens from Ollama, yield each chunk as it arrives.
    Yields an empty string if unavailable.
    """
    try:
        import ollama as _ol
        for chunk in _ol.chat(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            stream=True,
            options={"temperature": 0.05, "num_predict": 600},
        ):
            content = chunk.get("message", {}).get("content", "")
            if content:
                yield content
    except Exception as exc:
        log.debug("[DeepCtx] Ollama stream failed: %s", exc)
        yield ""


def _call_ollama_sync(prompt: str, model: str = "phi3:mini") -> str:
    """Call Ollama synchronously, return raw text."""
    collected = []
    for chunk in _call_ollama_stream(prompt, model):
        collected.append(chunk)
    return "".join(collected)


def _parse_ollama_json(text: str) -> dict:
    """Try to extract a JSON dict from LLM output."""
    if not text:
        return {}
    for strategy in [
        lambda t: json.loads(t.strip()),
        lambda t: json.loads(re.search(r"```(?:json)?\s*(\{.*?\})\s*```", t, re.DOTALL).group(1)),
        lambda t: json.loads(sorted(re.findall(r"\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}", t, re.DOTALL), key=len, reverse=True)[0]),
        lambda t: json.loads(re.search(r"\{[^{}]*\}", t, re.DOTALL).group(0)),
    ]:
        try:
            return strategy(text)
        except Exception:
            pass
    return {}


# ═══════════════════════════════════════════════════════════════════════════════
# Engine
# ═══════════════════════════════════════════════════════════════════════════════

class DeepContextEngine:
    """
    Recursive codebase traversal + Ollama-powered exploitability engine.

    Usage:
        engine = DeepContextEngine()
        for step in engine.analyze(finding, project_root="/path/to/repo"):
            send_sse(step)
    """

    def __init__(self):
        self._visited: set = set()
        self._context_blocks: List[str] = []
        self._files_explored: int = 0
        self._searches_done: int = 0
        self._project_root: Optional[Path] = None

    # ── Public entry point ────────────────────────────────────────────────────

    def analyze(self, finding: dict, project_root: Optional[str] = None) -> Iterator[dict]:
        self._visited.clear()
        self._context_blocks.clear()
        self._files_explored = 0
        self._searches_done  = 0
        self._project_root   = Path(project_root) if project_root else None

        file_path   = finding.get("file_path", "")
        line_number = int(finding.get("line_number") or 0)
        vuln_type   = finding.get("vuln_type") or finding.get("type", "unknown")
        description = finding.get("description", "")
        scan_type   = (finding.get("scan_type") or "").upper()
        rule_id     = (finding.get("rule_id") or "").lower()
        package     = finding.get("package") or ""
        cve_id      = finding.get("cve_id") or ""

        is_sca = (
            scan_type == "SCA"
            or rule_id.startswith("sca-")
            or bool(package)
            or bool(cve_id and "ghsa" in cve_id.lower())
        )

        # ── Step 0: announce ─────────────────────────────────────────────────
        yield self._step("thinking",
                         f"Analysing `{vuln_type}` in {self._short(file_path)}",
                         "Examining finding for context sufficiency…",
                         finding.get("context_window") or finding.get("code_snippet") or "")

        # ── Branch: SCA vs SAST ───────────────────────────────────────────────
        if is_sca:
            yield from self._analyze_sca(finding, package, cve_id, description)
        else:
            yield from self._analyze_sast(finding, file_path, line_number, vuln_type)

        # ── Final Ollama verdict ──────────────────────────────────────────────
        yield self._step("thinking",
                         "Calling AI for final verdict",
                         f"Explored {self._files_explored} file(s), {self._searches_done} search(es). "
                         "Sending accumulated context to AI for assessment…")

        verdict = self._build_verdict_with_ollama(finding)
        yield self._step("verdict",
                         self._exploration_label(),
                         verdict["summary"],
                         json.dumps(verdict))

    # ── SCA analysis ──────────────────────────────────────────────────────────

    def _analyze_sca(self, finding: dict, package: str, cve_id: str,
                     description: str) -> Iterator[dict]:
        pkg_name = package or (cve_id or "unknown dependency").split("-")[0].lower()
        version  = finding.get("version") or "unknown version"

        yield self._step("snippet", finding.get("file_path", "manifest"),
                         f"SCA finding — `{pkg_name}` {version} ({cve_id or 'No CVE ID'}). "
                         "Checking project for actual usage of this package…",
                         description)

        # Search for import/require statements of this package
        if self._project_root and self._project_root.exists() and pkg_name:
            yield self._step("thinking", pkg_name,
                             f"Scanning project for `import {pkg_name}` / "
                             f"`require('{pkg_name}')` / `from {pkg_name}` …")

            usage_files = self._find_package_usage(pkg_name)
            self._searches_done += 1

            if usage_files:
                for fp, sample_line, lineno in usage_files[:3]:
                    self._files_explored += 1
                    self._context_blocks.append(
                        f"# {fp} — uses `{pkg_name}`\n{sample_line}"
                    )
                    yield self._step("file", fp,
                                     f"Found usage of `{pkg_name}` on line {lineno} — "
                                     "the vulnerable library IS imported in this project",
                                     sample_line)
            else:
                yield self._step("search", pkg_name,
                                 f"No direct `import {pkg_name}` found in the project. "
                                 "Package may be an indirect transitive dependency.")
        else:
            yield self._step("search", pkg_name,
                             "Project root unavailable — cannot search for package usage. "
                             "Analysis based on CVE data only.")

        self._context_blocks.append(
            f"# SCA Finding\nPackage: {pkg_name} {version}\nCVE/GHSA: {cve_id}\n"
            f"Description: {description}"
        )

    # ── SAST analysis ─────────────────────────────────────────────────────────

    def _analyze_sast(self, finding: dict, file_path: str, line_number: int,
                      vuln_type: str) -> Iterator[dict]:
        snippet = (
            finding.get("context_window") or
            finding.get("code_snippet") or ""
        )

        needs_more = not snippet or len(snippet.strip().split("\n")) < 4
        if not needs_more:
            yield self._step("snippet", file_path,
                             "Snippet is self-contained — proceeding with file-level context",
                             snippet)
        else:
            yield self._step("snippet", file_path,
                             "Snippet is minimal — escalating to full source file for context",
                             snippet)

        # ── Read the source file ──────────────────────────────────────────────
        file_content = self._read_file(file_path)
        if not file_content:
            yield self._step("search", file_path,
                             f"Source file not accessible at `{file_path}`. "
                             "This typically happens for remote/temp scans. "
                             "AI verdict will use snippet context only.")
            self._searches_done += 1
            return

        self._files_explored += 1
        self._visited.add(str(Path(file_path).resolve()))

        # Extract containing function
        func_body, func_name, class_name = self._extract_containing_function(
            file_content, line_number, file_path
        )
        where = f"`{func_name}()`" if func_name else f"line {line_number} region"
        ctx   = f" in class `{class_name}`" if class_name else ""
        label = f"{self._short(file_path)} › {where}{ctx}"

        self._context_blocks.append(
            f"# {file_path} (containing function)\n{func_body or snippet}"
        )
        yield self._step("file", file_path,
                         f"Explored {label}",
                         func_body or snippet[:800])

        # ── Follow cross-file calls ───────────────────────────────────────────
        if func_body and self._files_explored < MAX_FILES:
            calls = self._find_external_calls(func_body, file_content, file_path)
            for call in calls[:3]:
                if self._files_explored >= MAX_FILES:
                    break
                yield from self._follow_call(call, file_path, file_content, vuln_type)

    def _follow_call(self, call: dict, origin_file: str, origin_content: str,
                     vuln_type: str) -> Iterator[dict]:
        name   = call["name"]
        module = call.get("module", "")

        yield self._step("thinking", f"Following `{name}()`",
                         f"Tracing call to `{name}()` — "
                         f"imported from `{module or 'local scope'}`…")

        target_path = self._resolve_call(name, module, origin_file, origin_content)
        if not target_path:
            self._searches_done += 1
            yield self._step("search", name,
                             f"`{name}()` resolves to an external library or could not be found locally. "
                             "External libs provide their own security boundaries.")
            return

        resolved = str(Path(target_path).resolve())
        if resolved in self._visited:
            return

        content = self._read_file(target_path)
        if not content:
            return

        self._files_explored += 1
        self._visited.add(resolved)

        fn_body, fn_name, _ = self._extract_function_by_name(content, name)
        excerpt = fn_body or content[:600]

        finding_note = self._classify_excerpt(name, excerpt, vuln_type, target_path)
        self._context_blocks.append(f"# {target_path} → `{name}()`\n{excerpt}")
        self._searches_done += 1

        yield self._step("file", target_path,
                         f"Explored {self._short(target_path)} › {finding_note}",
                         excerpt)

    # ── Ollama-powered verdict ─────────────────────────────────────────────────

    def _build_verdict_with_ollama(self, finding: dict) -> dict:
        combined_context = "\n\n".join(self._context_blocks)
        vuln_type = finding.get("vuln_type") or finding.get("type", "unknown")

        # Quick training-data check first (no LLM needed)
        is_training = any(
            re.search(p, combined_context, re.IGNORECASE) for p in _TRAINING_SIGNALS
        )
        if is_training:
            return self._static_verdict("FALSE_POSITIVE", 0.95,
                "This is confirmed training/test data. The 'vulnerable' code exists "
                "as a labeled string literal and is never executed as real code.",
                finding)

        # ── Attempt Ollama ────────────────────────────────────────────────────
        if _ollama_available():
            prompt = self._build_verdict_prompt(finding, combined_context)
            raw    = _call_ollama_sync(prompt)
            parsed = _parse_ollama_json(raw)

            if parsed and "verdict" in parsed:
                v = parsed.get("verdict", "UNCERTAIN")
                c = float(parsed.get("confidence", 0.5))
                r = parsed.get("reasoning", "No reasoning provided.")
                return {
                    "verdict":        v,
                    "exploitable":    v == "TRUE_POSITIVE",
                    "confidence":     round(c, 2),
                    "summary":        r,
                    "files_explored": self._files_explored,
                    "searches_done":  self._searches_done,
                    "context_used":   bool(self._context_blocks),
                    "ai_powered":     True,
                }

        # ── Heuristic fallback ────────────────────────────────────────────────
        safe_hits   = [l for l, ps in _SAFE_PATTERNS.items()
                       if any(re.search(p, combined_context) for p in ps)]
        danger_hits = [l for l, ps in _DANGER_PATTERNS.items()
                       if any(re.search(p, combined_context) for p in ps)]
        has_input   = any(re.search(p, combined_context)
                          for p in [r"request\.", r"args\[", r"form\[", r"stdin", r"input\("])

        if safe_hits and not danger_hits:
            return self._static_verdict("FALSE_POSITIVE", 0.72,
                f"Effective mitigation found: {', '.join(safe_hits[:2])}. "
                "No direct user-input to sink path without sanitization detected.",
                finding)
        if danger_hits and has_input and not safe_hits:
            return self._static_verdict("TRUE_POSITIVE", 0.78,
                f"User-controlled input flows to the `{vuln_type}` sink. "
                f"Danger patterns: {', '.join(danger_hits[:2])}. No sanitization found.",
                finding)

        return self._static_verdict("UNCERTAIN", 0.45,
            f"Insufficient context to determine exploitability with high confidence. "
            f"Explored {self._files_explored} file(s) and {self._searches_done} search(es). "
            f"The full call chain from user input to the `{vuln_type}` sink "
            "could not be fully traced. Manual review is recommended.",
            finding)

    def _build_verdict_prompt(self, finding: dict, code_context: str) -> str:
        vuln_type   = finding.get("vuln_type") or finding.get("type", "unknown")
        description = finding.get("description", "")
        file_path   = finding.get("file_path", "unknown")
        line_number = finding.get("line_number", "?")
        severity    = finding.get("severity", "MEDIUM")
        package     = finding.get("package", "")
        cve_id      = finding.get("cve_id", "")
        scan_type   = finding.get("scan_type", "SAST")

        context_display = code_context[:4000] if code_context else "(No code available)"
        sca_block = ""
        if package or cve_id:
            sca_block = f"\n  Package : {package}\n  CVE/GHSA: {cve_id}"

        return f"""You are a Principal Application Security Engineer. Analyse this security finding and determine if it is exploitable.

FINDING:
  File     : {file_path}:{line_number}
  Type     : {vuln_type}
  Severity : {severity}
  Scan     : {scan_type}
  Desc     : {description}{sca_block}

CODE / CONTEXT EXPLORED ({self._files_explored} file(s) traversed):
```
{context_display}
```

Determine:
1. Is user-controlled input reaching a dangerous sink WITHOUT sanitization?
2. For SCA: Is this package actually used in the project? Does the CVE affect this use case?
3. Is there any effective mitigation (parameterized queries, escaping, ORM, etc.)?

Respond with ONLY this JSON (no text before or after):
{{
  "verdict": "TRUE_POSITIVE",
  "confidence": 0.85,
  "reasoning": "One sentence with specific evidence from the code above."
}}

verdict must be exactly: TRUE_POSITIVE, FALSE_POSITIVE, or UNCERTAIN"""

    def _static_verdict(self, verdict: str, confidence: float,
                        summary: str, finding: dict) -> dict:
        return {
            "verdict":        verdict,
            "exploitable":    verdict == "TRUE_POSITIVE",
            "confidence":     confidence,
            "summary":        summary,
            "files_explored": self._files_explored,
            "searches_done":  self._searches_done,
            "context_used":   bool(self._context_blocks),
            "ai_powered":     False,
        }

    # ── SCA: find package imports across project ──────────────────────────────

    def _find_package_usage(self, package: str) -> List[Tuple[str, str, int]]:
        """Search project for files that import/require `package`."""
        if not self._project_root:
            return []

        # Normalize package name (pip uses underscores, imports use hyphens sometimes)
        pkg_variants = {
            package,
            package.replace("-", "_"),
            package.replace("_", "-"),
            package.split(".")[0],
        }

        results: List[Tuple[str, str, int]] = []
        patterns = []
        for v in pkg_variants:
            patterns += [
                re.compile(rf"\bimport\s+{re.escape(v)}\b", re.IGNORECASE),
                re.compile(rf"\bfrom\s+{re.escape(v)}\b", re.IGNORECASE),
                re.compile(rf"""require\s*\(\s*['\"]{re.escape(v)}['\"]""", re.IGNORECASE),
                re.compile(rf"""import\s+.*\s+from\s+['\"]{re.escape(v)}""", re.IGNORECASE),
            ]

        extensions = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".rb", ".java"}
        skip_dirs  = {"node_modules", ".git", "venv", ".venv", "__pycache__",
                      "dist", "build", ".tox", "site-packages"}

        try:
            for path in self._project_root.rglob("*"):
                if not path.is_file():
                    continue
                if any(d in path.parts for d in skip_dirs):
                    continue
                if path.suffix not in extensions:
                    continue
                try:
                    text = path.read_text(encoding="utf-8", errors="ignore")
                    for i, line in enumerate(text.splitlines(), 1):
                        for pat in patterns:
                            if pat.search(line):
                                results.append((str(path), line.strip(), i))
                                break
                        if results and len(results) >= 5:
                            break
                except Exception:
                    pass
                if len(results) >= 5:
                    break
        except Exception:
            pass

        return results

    # ── File reading ──────────────────────────────────────────────────────────

    def _read_file(self, file_path: str) -> Optional[str]:
        try:
            p = Path(file_path)
            if not p.exists() and self._project_root:
                p = self._project_root / file_path
            if not p.exists():
                return None
            return p.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_CHARS]
        except Exception:
            return None

    # ── AST function extraction ───────────────────────────────────────────────

    def _extract_containing_function(self, content: str, target_line: int,
                                      file_path: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        if file_path.endswith(".py"):
            try:
                result = self._ast_containing_function(content, target_line)
                if result[0]:
                    return result
            except Exception:
                pass
        lines = content.split("\n")
        s = max(0, target_line - CONTEXT_LINES)
        e = min(len(lines), target_line + CONTEXT_LINES + 1)
        return "\n".join(lines[s:e]), None, None

    def _ast_containing_function(self, content: str,
                                  target_line: int) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        tree  = ast.parse(content)
        lines = content.split("\n")
        best_node, best_class, best_start = None, None, 0

        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                for item in ast.walk(node):
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        s = item.lineno
                        e = getattr(item, "end_lineno", s + 50)
                        if s <= target_line <= e and s > best_start:
                            best_start, best_node, best_class = s, item, node.name
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                s = node.lineno
                e = getattr(node, "end_lineno", s + 50)
                if s <= target_line <= e and s > best_start:
                    best_start, best_node, best_class = s, node, None

        if best_node:
            s = best_node.lineno - 1
            e = getattr(best_node, "end_lineno", s + 60)
            return "\n".join(lines[s:e]), best_node.name, best_class
        return None, None, None

    def _extract_function_by_name(self, content: str,
                                   func_name: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        try:
            tree  = ast.parse(content)
            lines = content.split("\n")
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.name == func_name:
                        s = node.lineno - 1
                        e = getattr(node, "end_lineno", s + 60)
                        return "\n".join(lines[s:e]), func_name, None
        except Exception:
            pass
        m = re.search(rf"def\s+{re.escape(func_name)}\s*\(", content)
        if m:
            s = content[: m.start()].count("\n")
            lines = content.split("\n")
            return "\n".join(lines[s: s + 40]), func_name, None
        return None, None, None

    # ── Import resolution ─────────────────────────────────────────────────────

    def _parse_imports(self, content: str) -> Dict[str, dict]:
        imports: Dict[str, dict] = {}
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        key = alias.asname or alias.name.split(".")[0]
                        imports[key] = {"source": alias.name, "kind": "import"}
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    for alias in node.names:
                        key = alias.asname or alias.name
                        imports[key] = {"source": mod, "name": alias.name, "kind": "from"}
        except Exception:
            for m in re.finditer(
                r"^(?:from\s+([\w.]+)\s+)?import\s+([\w,\s]+)", content, re.MULTILINE
            ):
                src   = m.group(1) or ""
                names = [n.strip() for n in m.group(2).split(",")]
                for name in names:
                    name = re.split(r"\s+as\s+", name)[0].strip()
                    if name:
                        imports[name] = {"source": src, "kind": "import"}
        return imports

    def _find_external_calls(self, func_body: str, full_file: str,
                              file_path: str) -> List[dict]:
        imports = self._parse_imports(full_file)
        calls: List[dict] = []
        seen: set = set()

        for m in re.finditer(r"\b(\w+)\.(\w+)\s*\(", func_body):
            alias, meth = m.group(1), m.group(2)
            if alias in imports and f"{alias}.{meth}" not in seen:
                seen.add(f"{alias}.{meth}")
                calls.append({"name": meth, "module": imports[alias].get("source", alias), "alias": alias})

        for m in re.finditer(r"\b([a-z_]\w+)\s*\(", func_body):
            fn = m.group(1)
            if fn in imports and fn not in seen:
                seen.add(fn)
                calls.append({"name": imports[fn].get("name", fn), "module": imports[fn].get("source", ""), "alias": fn})

        return calls[:5]

    def _resolve_call(self, func_name: str, module: str,
                       origin_file: str, origin_content: str) -> Optional[str]:
        if not self._project_root:
            return None
        candidates: List[Path] = []
        if module:
            mod_path = module.replace(".", "/")
            candidates += [
                self._project_root / f"{mod_path}.py",
                self._project_root / mod_path / "__init__.py",
                Path(origin_file).parent / f"{mod_path}.py",
                Path(origin_file).parent / f"{module.split('.')[-1]}.py",
            ]
        parent = Path(origin_file).parent
        for py_file in sorted(parent.glob("*.py")):
            if str(py_file.resolve()) not in self._visited:
                try:
                    txt = py_file.read_text(encoding="utf-8", errors="ignore")
                    if re.search(rf"\bdef\s+{re.escape(func_name)}\s*\(", txt):
                        candidates.insert(0, py_file)
                except Exception:
                    pass
        for c in candidates:
            if c.exists() and str(c.resolve()) not in self._visited:
                return str(c)
        return None

    # ── Excerpt classifier ────────────────────────────────────────────────────

    def _classify_excerpt(self, func_name: str, code: str,
                           vuln_type: str, file_path: str) -> str:
        code_l = code.lower()
        for pat in _TRAINING_SIGNALS:
            if re.search(pat, code, re.IGNORECASE):
                return "Training/fixture data — code only exists as a string literal"
        for label, patterns in _DANGER_PATTERNS.items():
            for p in patterns:
                if re.search(p, code_l):
                    return f"⚠ Contains {label}"
        for label, patterns in _SAFE_PATTERNS.items():
            for p in patterns:
                if re.search(p, code_l):
                    return f"✓ Has {label} — likely mitigated"
        return f"`{func_name}()` retrieved — included in AI context"

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _step(self, step_type: str, target: str, summary: str,
              content: str = "") -> dict:
        return {
            "type":    step_type,
            "target":  target,
            "summary": summary,
            "content": content[:MAX_FUNC_CHARS] if content else "",
            "stats":   {"files": self._files_explored, "searches": self._searches_done},
        }

    def _short(self, path: str) -> str:
        parts = Path(path).parts
        return "/".join(parts[-2:]) if len(parts) >= 2 else path

    def _exploration_label(self) -> str:
        f = self._files_explored
        s = self._searches_done
        parts = [f"Explored {f} file{'s' if f != 1 else ''}"]
        if s:
            parts.append(f"{s} search{'es' if s != 1 else ''}")
        return ", ".join(parts)
