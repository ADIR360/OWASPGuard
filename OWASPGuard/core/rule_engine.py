"""
Rule engine for loading and applying security rules.
This is the core IP of the tool.

Features:
  • Loads rules from JSON files at startup.
  • Hot-reloads rules every 30 s when files change (SHA-256 watched).
  • Each rule carries a confidence_weight (0.0-1.0) so the ensemble
    combiner can down-weight low-precision rules automatically.
"""
import json
import re
import hashlib
import threading
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field


@dataclass
class Rule:
    """Represents a security detection rule."""
    id: str
    language: str
    pattern: str
    severity: str
    owasp_category: str
    description: str
    recommendation: str
    pattern_type: str = "regex"          # regex, ast, or file_pattern
    file_pattern: Optional[str] = None   # For config file scanning
    confidence_weight: float = 0.8       # 0.0–1.0; penalise low-precision rules
    compiled_pattern: Optional[re.Pattern] = field(default=None, repr=False)

    def __post_init__(self):
        """Compile regex pattern for performance."""
        if self.pattern_type == "regex" and self.pattern:
            try:
                self.compiled_pattern = re.compile(
                    self.pattern, re.IGNORECASE | re.MULTILINE
                )
            except re.error:
                self.compiled_pattern = None


class RuleEngine:
    """Loads and applies security rules with hot-reload support."""

    _WATCH_INTERVAL = 30  # seconds between reload checks

    def __init__(self, rules_dir: str = "rules"):
        """
        Initialise rule engine.

        Args:
            rules_dir: Directory containing rule JSON files.
        """
        self.rules_dir = Path(rules_dir)
        self.rules: List[Rule] = []
        self._file_hashes: Dict[str, str] = {}   # filename → sha256
        self._lock = threading.RLock()
        self._load_rules()
        self._start_hot_reload_watcher()

    # ── Loading ───────────────────────────────────────────────────────────────
    def _load_rules(self):
        """Load all rules from JSON files."""
        if not self.rules_dir.exists():
            self.rules_dir = Path(__file__).parent.parent / "rules"

        rule_files = [
            "injection.json", "crypto_failures.json", "access_control.json",
            "misconfiguration.json", "ssrf.json", "auth_failures.json",
            "logging_failures.json", "insecure_design.json", "data_integrity.json",
        ]

        for rule_file in rule_files:
            rule_path = self.rules_dir / rule_file
            if rule_path.exists():
                self._load_rule_file(rule_path)

    def _load_rule_file(self, rule_path: Path):
        """Load rules from a single JSON file and update the hash cache."""
        try:
            with open(rule_path, "r", encoding="utf-8") as f:
                data = json.load(f)

            new_rules: List[Rule] = []
            items = data if isinstance(data, list) else data.get("rules", [])
            for rule_data in items:
                rule = self._create_rule(rule_data)
                if rule:
                    new_rules.append(rule)

            # Update hash
            self._file_hashes[rule_path.name] = self._hash_file(rule_path)
            return new_rules

        except (json.JSONDecodeError, IOError) as e:
            print(f"Warning: Could not load rules from {rule_path}: {e}")
            return []

    def _create_rule(self, rule_data: Dict[str, Any]) -> Optional[Rule]:
        """Create a Rule object from a dictionary."""
        try:
            return Rule(
                id=rule_data.get("id", ""),
                language=rule_data.get("language", "any"),
                pattern=rule_data.get("pattern", ""),
                severity=rule_data.get("severity", "MEDIUM"),
                owasp_category=rule_data.get("owasp", ""),
                description=rule_data.get("description", ""),
                recommendation=rule_data.get("recommendation", ""),
                pattern_type=rule_data.get("pattern_type", "regex"),
                file_pattern=rule_data.get("file_pattern"),
                confidence_weight=float(rule_data.get("confidence_weight", 0.8)),
            )
        except Exception as e:
            print(f"Warning: Invalid rule data: {e}")
            return None

    # ── Hot-reload watcher ───────────────────────────────────────────────────
    @staticmethod
    def _hash_file(path: Path) -> str:
        try:
            return hashlib.sha256(path.read_bytes()).hexdigest()
        except Exception:
            return ""

    def _reload_one(self, rule_path: Path):
        """Reload a single rule file and merge changes into self.rules."""
        new_rules = self._load_rule_file(rule_path)
        if new_rules is None:
            return
        with self._lock:
            # Remove old rules from this file (match by rule_id prefix convention)
            existing_ids = {r.id for r in new_rules}
            self.rules = [r for r in self.rules if r.id not in existing_ids]
            self.rules.extend(new_rules)
        print(f"[RuleEngine] Hot-reloaded {len(new_rules)} rules from {rule_path.name}")

    def _start_hot_reload_watcher(self):
        """Start a daemon thread that watches rule files for changes."""
        def _watch():
            while True:
                time.sleep(self._WATCH_INTERVAL)
                if not self.rules_dir.exists():
                    continue
                for rule_path in self.rules_dir.glob("*.json"):
                    current_hash = self._hash_file(rule_path)
                    cached_hash  = self._file_hashes.get(rule_path.name, "")
                    if current_hash != cached_hash:
                        try:
                            self._reload_one(rule_path)
                        except Exception as exc:
                            print(f"[RuleEngine] Hot-reload error for {rule_path.name}: {exc}")

        t = threading.Thread(target=_watch, daemon=True, name="RuleEngineWatcher")
        t.start()

    # ── Query helpers ─────────────────────────────────────────────────────────
    def get_rules_for_language(self, language: str) -> List[Rule]:
        """Return rules applicable to a specific language."""
        with self._lock:
            return [r for r in self.rules if r.language in [language, "any"]]

    def get_rules_for_owasp(self, owasp_category: str) -> List[Rule]:
        """Return rules for a specific OWASP category."""
        with self._lock:
            return [r for r in self.rules if r.owasp_category == owasp_category]

    # ── Matching ──────────────────────────────────────────────────────────────
    def match_rule(self, rule: Rule, content: str, file_path: Path) -> List[Dict[str, Any]]:
        """Match a rule against file content.

        Returns:
            List of finding dicts (empty if no matches).
        """
        findings = []

        if rule.pattern_type == "regex" and rule.compiled_pattern:
            for line_num, line in enumerate(content.split("\n"), 1):
                for match in rule.compiled_pattern.finditer(line):
                    findings.append({
                        "rule_id":          rule.id,
                        "line_number":      line_num,
                        "line_content":     line.strip(),
                        "match":            match.group(0),
                        "file_path":        str(file_path),
                        "severity":         rule.severity,
                        "owasp_category":   rule.owasp_category,
                        "description":      rule.description,
                        "recommendation":   rule.recommendation,
                        "confidence_weight": rule.confidence_weight,
                    })

        elif rule.pattern_type == "file_pattern":
            if rule.file_pattern and rule.file_pattern in file_path.name:
                if rule.compiled_pattern and rule.compiled_pattern.search(content):
                    findings.append({
                        "rule_id":          rule.id,
                        "line_number":      0,
                        "line_content":     "",
                        "match":            "File pattern match",
                        "file_path":        str(file_path),
                        "severity":         rule.severity,
                        "owasp_category":   rule.owasp_category,
                        "description":      rule.description,
                        "recommendation":   rule.recommendation,
                        "confidence_weight": rule.confidence_weight,
                    })

        return findings
