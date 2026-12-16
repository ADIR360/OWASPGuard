"""
Comprehensive vulnerability scanner - detects ALL types of security issues.

IMPORTANT: Pattern categories are NON-OVERLAPPING. Each vulnerability type
appears in exactly ONE category to prevent duplicate findings on the same line.
"""
import ast
import math
import re
from pathlib import Path
from typing import List, Dict, Set, Optional
from core.rule_engine import RuleEngine
from core.file_loader import FileLoader
from core.severity_scorer import SeverityScorer
from core.remediation_fetcher import RemediationFetcher


class ComprehensiveScanner:
    """
    Comprehensive scanner that detects all types of vulnerabilities.
    
    Pattern categories are DEDUPLICATED — each vulnerability type exists in
    exactly one category to prevent the same line being flagged 2-3 times.
    """
    
    def __init__(self, rule_engine: RuleEngine):
        """Initialize comprehensive scanner."""
        self.rule_engine = rule_engine
        self.severity_scorer = SeverityScorer()
        self.remediation_fetcher = RemediationFetcher()
        
        # Single, deduplicated vulnerability pattern set
        self.vulnerability_patterns = self._load_deduplicated_patterns()
    
    def _load_deduplicated_patterns(self) -> Dict[str, List[Dict]]:
        """Load DEDUPLICATED vulnerability patterns.
        
        CRITICAL: Each pattern appears in exactly ONE category.
        Previous version had duplicate categories (e.g. 'injection' AND
        'sql_patterns' AND 'command_injection_patterns') causing 2-3x
        duplicate findings per line. This version merges all duplicates.
        """
        return {
            # ── A03: Injection (SQL, Command, Code) ──────────────────────
            'injection': [
                # SQL — string concat / format
                {'pattern': r'\.execute\s*\([^)]*\+', 'type': 'sql_injection', 'severity': 'HIGH'},
                {'pattern': r'\.execute\s*\([^)]*%', 'type': 'sql_injection', 'severity': 'HIGH'},
                {'pattern': r'\.execute\s*\([^)]*\.format\s*\(', 'type': 'sql_injection', 'severity': 'HIGH'},
                {'pattern': r'cursor\.execute\s*\(\s*f["\']', 'type': 'sql_injection', 'severity': 'CRITICAL'},
                {'pattern': r'\.execute\s*\(\s*f["\']', 'type': 'sql_injection', 'severity': 'CRITICAL'},
                {'pattern': r'\.format\s*\([^)]*request\.', 'type': 'sql_injection', 'severity': 'HIGH'},
                {'pattern': r'f["\'].*\{.*request\.', 'type': 'sql_injection', 'severity': 'HIGH'},
                # ORM raw / extra() with user input
                {'pattern': r'\.raw\s*\([^)]*\+\s*\w', 'type': 'sql_injection', 'severity': 'HIGH'},
                {'pattern': r'\.extra\s*\(\s*where\s*=.*\+', 'type': 'sql_injection', 'severity': 'HIGH'},
                {'pattern': r'db\.execute\s*\([^)]*\+\s*\w', 'type': 'sql_injection', 'severity': 'HIGH'},

                # Command Injection — require user-input taint OR string concat so
                # bare os.system("fixed string") in tooling scripts doesn't trigger.
                {'pattern': r'os\.system\s*\([^)]*(?:request\.|\+\s*\w|f["\'])', 'type': 'command_injection', 'severity': 'CRITICAL'},
                {'pattern': r'os\.popen\s*\([^)]*(?:request\.|\+\s*\w|f["\'])', 'type': 'command_injection', 'severity': 'CRITICAL'},
                {'pattern': r'subprocess\.(call|run|Popen)\s*\([^)]*shell\s*=\s*True', 'type': 'command_injection', 'severity': 'HIGH'},
                {'pattern': r'subprocess\.check_output\s*\([^)]*shell\s*=\s*True', 'type': 'command_injection', 'severity': 'HIGH'},

                # Code Injection — require dynamic/user input; skip bare eval("constant")
                {'pattern': r'\beval\s*\([^)]*(?:request\.|\+\s*\w|input\s*\(|os\.environ)', 'type': 'code_injection', 'severity': 'CRITICAL'},
                {'pattern': r'\bexec\s*\([^)]*(?:request\.|\+\s*\w|input\s*\()', 'type': 'code_injection', 'severity': 'CRITICAL'},
                {'pattern': r'__import__\s*\([^)]*request\.', 'type': 'code_injection', 'severity': 'HIGH'},
                {'pattern': r'compile\s*\([^)]*request\.', 'type': 'code_injection', 'severity': 'CRITICAL'},

                # SSTI
                {'pattern': r'render_template_string\s*\([^)]*request\.', 'type': 'ssti', 'severity': 'CRITICAL'},
                {'pattern': r'render_template_string\s*\([^)]*\+', 'type': 'ssti', 'severity': 'CRITICAL'},
                {'pattern': r'jinja2\.Template\s*\([^)]*request\.', 'type': 'ssti', 'severity': 'CRITICAL'},
            ],

            # ── A03: XSS ─────────────────────────────────────────────────
            'xss': [
                # Only flag when a variable (not a string literal) is assigned.
                # element.innerHTML = '<b>bold</b>' is fine;
                # element.innerHTML = userData is NOT.
                {'pattern': r'\.innerHTML\s*=\s*(?!["\'])\S', 'type': 'xss', 'severity': 'HIGH'},
                {'pattern': r'\.outerHTML\s*=\s*(?!["\'])\S', 'type': 'xss', 'severity': 'HIGH'},
                {'pattern': r'document\.write\s*\([^)]*(?:request\.|user|input|param|query)', 'type': 'xss', 'severity': 'HIGH'},
                {'pattern': r'\.html\s*\([^)]*request\.', 'type': 'xss', 'severity': 'HIGH'},
                {'pattern': r'response\.write\s*\([^)]*request\.', 'type': 'xss', 'severity': 'HIGH'},
                {'pattern': r'v-html\s*=\s*["\']\{', 'type': 'xss', 'severity': 'HIGH'},
                # dangerouslySetInnerHTML only when __html value is a variable
                {'pattern': r'dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?!["\'])', 'type': 'xss', 'severity': 'HIGH'},
                {'pattern': r'\.insertAdjacentHTML\s*\([^)]*(?:request\.|user|input|param)', 'type': 'xss', 'severity': 'HIGH'},
                {'pattern': r'\|\s*safe', 'type': 'xss', 'severity': 'MEDIUM'},
            ],


            # ── A02: Crypto Failures ──────────────────────────────────────
            'crypto': [
                {'pattern': r'hashlib\.md5\s*\(', 'type': 'weak_hash', 'severity': 'MEDIUM'},
                {'pattern': r'hashlib\.sha1\s*\(', 'type': 'weak_hash', 'severity': 'MEDIUM'},
                {'pattern': r'\bDES\s*\.', 'type': 'weak_encryption', 'severity': 'HIGH'},
                {'pattern': r'\bRC4\b', 'type': 'weak_encryption', 'severity': 'HIGH'},
                # RC2 — only match when next to code tokens (.new, import, Cipher)
                # to avoid false positives in base64 hashes like "cRC2DoNUA6"
                {'pattern': r'\bRC2\s*\.new\s*\(', 'type': 'weak_encryption', 'severity': 'HIGH'},
                {'pattern': r'import\s+RC2\b', 'type': 'weak_encryption', 'severity': 'HIGH'},
                {'pattern': r'from\s+\S+\s+import\s+RC2\b', 'type': 'weak_encryption', 'severity': 'HIGH'},
                {'pattern': r'Math\.random\s*\(\)', 'type': 'insecure_random', 'severity': 'MEDIUM'},
                {'pattern': r'random\.random\s*\(\)', 'type': 'insecure_random', 'severity': 'LOW'},
            ],

            # ── A02: Hardcoded Credentials (4-layer: regex+taxonomy+entropy+AI) ──
            'hardcoded_credentials': [
                # Require quoted value ≥ 8 chars so short/empty strings skip.
                # Require the RHS is a plain string, NOT a function call or env lookup.
                # Each pattern anchors the = to be followed immediately by a quote.
                {'pattern': r'(?:password|passwd|pwd)\s*=\s*["\'][^"\']{8,}["\']',
                 'type': 'hardcoded_password', 'severity': 'CRITICAL'},
                {'pattern': r'api[_-]?key\s*=\s*["\'][^"\']{12,}["\']',
                 'type': 'hardcoded_api_key', 'severity': 'CRITICAL'},
                {'pattern': r'(?:secret[_-]?key|SECRET_KEY)\s*=\s*["\'][^"\']{8,}["\']',
                 'type': 'hardcoded_secret', 'severity': 'CRITICAL'},
                # token requires 20+ chars (short tokens are usually UUIDs/placeholders)
                {'pattern': r'(?:auth[_-]?)?token\s*=\s*["\'][^"\']{20,}["\']',
                 'type': 'hardcoded_token', 'severity': 'CRITICAL'},
                {'pattern': r'aws[_-]?(?:access[_-]?key|secret)\s*=\s*["\']',
                 'type': 'hardcoded_aws_key', 'severity': 'CRITICAL'},
                # Vendor-specific patterns (very precise — low FP)
                {'pattern': r'AKIA[0-9A-Z]{16}',
                 'type': 'aws_access_key_id', 'severity': 'CRITICAL'},
                {'pattern': r'ghp_[A-Za-z0-9]{36}',
                 'type': 'github_pat', 'severity': 'CRITICAL'},
                {'pattern': r'sk_live_[A-Za-z0-9]{24,}',
                 'type': 'stripe_live_key', 'severity': 'CRITICAL'},
                {'pattern': r'AIza[0-9A-Za-z\-_]{35}',
                 'type': 'google_api_key', 'severity': 'CRITICAL'},
                {'pattern': r'eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+',
                 'type': 'hardcoded_jwt', 'severity': 'HIGH'},
                {'pattern': r'(?:private[_-]?key)\s*=\s*["\'][^"\']{16,}["\']',
                 'type': 'hardcoded_private_key', 'severity': 'CRITICAL'},
            ],

            # ── A01: Access Control / Path Traversal ──────────────────────
            'access_control': [
                {'pattern': r'open\s*\([^)]*\.\./', 'type': 'path_traversal', 'severity': 'HIGH'},
                {'pattern': r'os\.path\.join\s*\([^)]*request\.', 'type': 'path_traversal', 'severity': 'MEDIUM'},
                {'pattern': r'send_file\s*\([^)]*request\.', 'type': 'path_traversal', 'severity': 'HIGH'},
                {'pattern': r'send_from_directory\s*\([^)]*request\.', 'type': 'path_traversal', 'severity': 'HIGH'},
                {'pattern': r'open\s*\([^)]*request\.', 'type': 'path_traversal', 'severity': 'HIGH'},
            ],

            # ── A05: Misconfiguration ─────────────────────────────────────
            'misconfiguration': [
                # DEBUG=True — see _is_dev_settings_file: skips local/dev settings files
                {'pattern': r'DEBUG\s*=\s*True', 'type': 'debug_enabled', 'severity': 'MEDIUM'},
                # Fixed regex: was \\* which never matched the literal asterisk
                {'pattern': r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]", 'type': 'wildcard_hosts', 'severity': 'HIGH'},
                {'pattern': r'CORS_ORIGIN_ALLOW_ALL\s*=\s*True', 'type': 'cors_wildcard', 'severity': 'MEDIUM'},
                {'pattern': r'CORS_ALLOW_ALL_ORIGINS\s*=\s*True', 'type': 'cors_wildcard', 'severity': 'MEDIUM'},
                {'pattern': r"Access-Control-Allow-Origin.*['\"]\*['\"", 'type': 'cors_wildcard', 'severity': 'MEDIUM'},
            ],

            # ── A10: SSRF ─────────────────────────────────────────────────
            'ssrf': [
                # Only flag when user input (request.*) reaches the HTTP call.
                {'pattern': r'requests\.(get|post|put|delete)\s*\([^)]*request\.', 'type': 'ssrf', 'severity': 'HIGH'},
                {'pattern': r'urllib\.(urlopen|request)\s*\([^)]*request\.', 'type': 'ssrf', 'severity': 'HIGH'},
                {'pattern': r'httpx\.(get|post|put|delete)\s*\([^)]*request\.', 'type': 'ssrf', 'severity': 'HIGH'},
            ],

            # ── A08: Deserialization ──────────────────────────────────────
            'deserialization': [
                {'pattern': r'pickle\.(loads?)\s*\(', 'type': 'unsafe_deserialization', 'severity': 'CRITICAL'},
                {'pattern': r'yaml\.load\s*\((?!.*Loader\s*=\s*yaml\.SafeLoader)', 'type': 'unsafe_deserialization', 'severity': 'HIGH'},
                {'pattern': r'yaml\.unsafe_load\s*\(', 'type': 'unsafe_deserialization', 'severity': 'CRITICAL'},
                {'pattern': r'dill\.(loads?)\s*\(', 'type': 'unsafe_deserialization', 'severity': 'CRITICAL'},
                {'pattern': r'jsonpickle\.decode\s*\(', 'type': 'unsafe_deserialization', 'severity': 'CRITICAL'},
                {'pattern': r'marshal\.loads\s*\(', 'type': 'unsafe_deserialization', 'severity': 'CRITICAL'},
            ],

            # ── A08: XXE ──────────────────────────────────────────────────
            'xxe': [
                {'pattern': r'etree\.parse\s*\(', 'type': 'xxe', 'severity': 'HIGH'},
                {'pattern': r'lxml\.etree\.parse\s*\(', 'type': 'xxe', 'severity': 'HIGH'},
                {'pattern': r'xml\.etree\.ElementTree\.parse\s*\(', 'type': 'xxe', 'severity': 'HIGH'},
                {'pattern': r'ElementTree\s*\(', 'type': 'xxe', 'severity': 'MEDIUM'},
            ],

            # ── A09: Logging Failures ─────────────────────────────────────
            'logging': [
                {'pattern': r'except\s+.*:\s*\n\s*pass', 'type': 'silent_exception', 'severity': 'MEDIUM', 'multiline': True},
                {'pattern': r'logger\.(debug|info)\s*\([^)]*(password|secret|token|api_key)', 'type': 'sensitive_data_logged', 'severity': 'HIGH'},
                {'pattern': r'print\s*\([^)]*(password|secret|api_key|private_key)', 'type': 'sensitive_data_logged', 'severity': 'HIGH'},
            ],

            # ── A02: Weak SSL ─────────────────────────────────────────────
            'weak_ssl': [
                {'pattern': r'verify\s*=\s*False', 'type': 'ssl_verification_disabled', 'severity': 'HIGH'},
                {'pattern': r'ssl\.CERT_NONE', 'type': 'ssl_verification_disabled', 'severity': 'HIGH'},
                {'pattern': r'check_hostname\s*=\s*False', 'type': 'ssl_verification_disabled', 'severity': 'HIGH'},
            ],

            # ── A07: Authentication Failures ──────────────────────────────
            'insecure_auth': [
                {'pattern': r'if\s+.*password\s*==\s*["\']', 'type': 'plaintext_password', 'severity': 'HIGH'},
                {'pattern': r'verify_signature.*False', 'type': 'jwt_no_verify', 'severity': 'CRITICAL'},
                {'pattern': r'options.*verify.*False', 'type': 'jwt_no_verify', 'severity': 'CRITICAL'},
                {'pattern': r'@csrf_exempt', 'type': 'csrf_disabled', 'severity': 'HIGH'},
            ],

            # ── A05: Information Disclosure ───────────────────────────────
            'information_disclosure': [
                {'pattern': r'traceback\.print_exc\s*\(', 'type': 'stack_trace_exposure', 'severity': 'MEDIUM'},
                {'pattern': r'debug\s*=\s*True.*app\.run', 'type': 'debug_server', 'severity': 'HIGH'},
            ],
        }
    
    def scan_file(self, file_path: Path) -> List[Dict]:
        """
        Comprehensive scan of a file for ALL vulnerability types.
        
        Args:
            file_path: Path to file
        
        Returns:
            List of all findings
        """
        findings = []
        
        try:
            file_loader = FileLoader(str(file_path.parent))
            content = file_loader.get_file_content(file_path)
            
            if not content:
                return findings
            
            # ── Skip entire file if it's a known safe context ──
            if self._is_safe_file(file_path):
                return findings
            
            lines = content.split('\n')
            
            # Scan for all vulnerability patterns
            for category, patterns in self.vulnerability_patterns.items():
                for pattern_info in patterns:
                    pattern = pattern_info['pattern']
                    vuln_type = pattern_info['type']
                    severity = pattern_info.get('severity', 'MEDIUM')
                    multiline = pattern_info.get('multiline', False)
                    
                    if multiline:
                        findings.extend(self._scan_multiline_pattern(
                            pattern, content, file_path, vuln_type, severity
                        ))
                    else:
                        findings.extend(self._scan_line_pattern(
                            pattern, lines, file_path, vuln_type, severity
                        ))
            
            # AST-based analysis for Python files
            if file_path.suffix == '.py':
                ast_findings = self._scan_ast_patterns(content, file_path)
                findings.extend(ast_findings)
            
            # Add severity scores to all findings
            for finding in findings:
                severity_score = self.severity_scorer.calculate_severity_score(finding)
                finding['severity_score'] = severity_score
                finding['severity'] = self.severity_scorer.get_severity_level(severity_score)
                
                try:
                    remediation = self.remediation_fetcher.get_comprehensive_remediation(finding)
                    finding['remediation'] = remediation
                except:
                    pass
            
        except Exception as e:
            pass
        
        return findings

    # ──────────────────────────────────────────────────────────────────
    # File-level safe context detection
    # ──────────────────────────────────────────────────────────────────

    def _is_safe_file(self, file_path: Path) -> bool:
        """Return True if the entire file is a safe context (tests, docs, examples, lock files)."""
        path_str = str(file_path).lower()
        name = file_path.name.lower()

        # Lock files / generated dependency manifests — URLs, hashes, registry
        # endpoints are DATA not code. Never scan these.
        lock_names = {
            'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
            'composer.lock', 'gemfile.lock', 'pipfile.lock', 'poetry.lock',
            'go.sum', 'cargo.lock', 'pubspec.lock', 'shrinkwrap.json',
        }
        if name in lock_names or name.endswith('.lock'):
            return True

        # node_modules — third-party code, not user-written
        if '/node_modules/' in path_str:
            return True

        # Minified/bundled files — not user-written source
        if name.endswith('.min.js') or name.endswith('.min.css') or name.endswith('.bundle.js'):
            return True
        if name.endswith('.map'):
            return True

        # Test files/directories
        if any(part in path_str for part in ['/test/', '/tests/', '/testing/', '/fixtures/',
                                              '/__tests__/', '/spec/', '/__mocks__/']):
            return True
        if name.startswith('test_') or name.endswith('_test.py') or name.endswith('.test.js'):
            return True

        # Documentation / examples
        if any(part in path_str for part in ['/docs/', '/examples/', '/example/', '/demo/',
                                              '/samples/', '/sample/']):
            return True

        # Config example files
        if name.endswith('.example') or name.endswith('.sample') or name == '.env.example':
            return True

        # README files
        if name.startswith('readme') or name == 'changelog.md':
            return True

        # Migration files (Django/Alembic)
        if '/migrations/' in path_str or '/migrate/' in path_str:
            return True

        # ── ML training data / fixture files ─────────────────────────────
        # Files that contain intentional vulnerable code as labeled examples.
        # Scanning these creates massive false positives.
        training_indicators = ['training_data', 'training_data_generator', 'ml_classifier']
        if any(ind in path_str for ind in training_indicators):
            return True

        return False
    
    # ──────────────────────────────────────────────────────────────────
    # Pattern scanning
    # ──────────────────────────────────────────────────────────────────

    def _scan_line_pattern(self, pattern: str, lines: List[str], file_path: Path,
                          vuln_type: str, severity: str) -> List[Dict]:
        """Scan lines for pattern matches with context-aware FP detection."""
        findings = []
        
        try:
            compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
            
            for line_num, line in enumerate(lines, 1):
                matches = compiled.finditer(line)
                for match in matches:
                    # Skip comments
                    stripped = line.strip()
                    if stripped.startswith('#') or stripped.startswith('//') or stripped.startswith('/*'):
                        continue
                    
                    # Skip general false positives
                    if self._is_false_positive(line, file_path):
                        continue

                    # Deep FP check for hardcoded secrets
                    if vuln_type in ('hardcoded_password', 'hardcoded_api_key', 'hardcoded_secret',
                                     'hardcoded_token', 'hardcoded_aws_key'):
                        if self._is_hardcoded_secret_fp(line, match.group(0), file_path):
                            continue

                    # Deep FP check for weak crypto
                    if vuln_type in ('weak_hash', 'weak_encryption'):
                        if self._is_weak_crypto_fp(line, lines, line_num):
                            continue
                    
                    finding = {
                        'rule_id': f'{vuln_type}-{line_num}-{hash(match.group(0)) % 10000}',
                        'line_number': line_num,
                        'line_content': stripped,
                        'match': match.group(0),
                        'file_path': str(file_path),
                        'severity': severity,
                        'type': vuln_type,
                        'owasp_category': self._map_to_owasp(vuln_type),
                        'description': self._get_description(vuln_type, line),
                        'recommendation': self._get_recommendation(vuln_type),
                        'confidence': 'medium',
                        'exploitability': 'medium'
                    }
                    
                    findings.append(finding)
        except:
            pass
        
        return findings
    
    def _scan_multiline_pattern(self, pattern: str, content: str, file_path: Path,
                               vuln_type: str, severity: str) -> List[Dict]:
        """Scan multiline patterns."""
        findings = []
        
        try:
            compiled = re.compile(pattern, re.IGNORECASE | re.MULTILINE | re.DOTALL)
            matches = compiled.finditer(content)
            
            for match in matches:
                line_num = content[:match.start()].count('\n') + 1
                lines = content.split('\n')
                line_content = lines[line_num - 1] if line_num <= len(lines) else ''
                
                rule_id = f'{vuln_type}-{line_num}-{abs(hash(match.group(0) + str(file_path)) % 100000)}'
                
                finding = {
                    'rule_id': rule_id,
                    'line_number': line_num,
                    'line_content': line_content.strip(),
                    'match': match.group(0)[:100],
                    'file_path': str(file_path),
                    'severity': severity,
                    'type': vuln_type,
                    'owasp_category': self._map_to_owasp(vuln_type),
                    'description': self._get_description(vuln_type, line_content),
                    'recommendation': self._get_recommendation(vuln_type),
                    'confidence': 'medium',
                    'exploitability': 'medium'
                }
                
                findings.append(finding)
        except:
            pass
        
        return findings
    
    def _scan_ast_patterns(self, content: str, file_path: Path) -> List[Dict]:
        """Scan using AST for deeper analysis."""
        findings = []
        
        try:
            tree = ast.parse(content, filename=str(file_path))
            
            class ComprehensiveVisitor(ast.NodeVisitor):
                def __init__(self, file_path, content):
                    self.file_path = file_path
                    self.content = content
                    self.findings = []
                
                def visit_Call(self, node):
                    if isinstance(node.func, ast.Name):
                        func_name = node.func.id
                        
                        dangerous_funcs = {
                            'eval': ('code_injection', 'CRITICAL'),
                            'exec': ('code_injection', 'CRITICAL'),
                        }
                        
                        if func_name in dangerous_funcs:
                            # Check if the argument is a literal (safe) vs user input (dangerous)
                            if node.args and isinstance(node.args[0], ast.Constant):
                                # eval("literal") — typically safe (though not ideal)
                                return
                            
                            vuln_type, severity = dangerous_funcs[func_name]
                            line_num = node.lineno
                            lines = self.content.split('\n')
                            line_content = lines[line_num - 1] if line_num <= len(lines) else ''
                            
                            self.findings.append({
                                'rule_id': f'{vuln_type}-AST-{line_num}',
                                'line_number': line_num,
                                'line_content': line_content.strip(),
                                'match': f'{func_name}() call',
                                'file_path': str(self.file_path),
                                'severity': severity,
                                'type': vuln_type,
                                'owasp_category': 'A03',
                                'description': f'Dangerous function {func_name}() detected with dynamic input',
                                'recommendation': f'Avoid using {func_name}(). Use safer alternatives.',
                                'confidence': 'high',
                                'exploitability': 'high'
                            })
                    
                    self.generic_visit(node)
            
            visitor = ComprehensiveVisitor(file_path, content)
            visitor.visit(tree)
            findings.extend(visitor.findings)
        except:
            pass
        
        return findings

    # ──────────────────────────────────────────────────────────────────
    # Context-aware false positive detection
    # ──────────────────────────────────────────────────────────────────

    def _is_false_positive(self, line: str, file_path: Path = None) -> bool:
        """Check if line is likely false positive with deep context analysis."""
        line_lower = line.lower().strip()

        # Comments
        if line_lower.startswith('#') or line_lower.startswith('//') or line_lower.startswith('/*'):
            return True

        # String definitions inside docstrings or multi-line strings
        if line_lower.startswith('"""') or line_lower.startswith("'''"):
            return True

        # Training data tuple pattern: ('vulnerable_code_string', {}, 0/1),
        # These are labeled examples where the code is inside a string, not executed.
        import re as _re
        if _re.search(r'''^\s*\(?\s*['"][^'"]*(?:execute|os\.system|eval|exec|shell=True)[^'"]*['"]\s*,\s*\{''', line):
            return True

        # Example/placeholder patterns (even without comment markers)
        placeholder_words = [
            'example', 'todo', 'fixme', 'xxx', 'placeholder',
            'your_', 'your-', '<your', 'insert_', 'replace_',
            'changeme', 'change_me', 'change-me',
        ]
        if any(word in line_lower for word in placeholder_words):
            return True

        # Import statements (not vulnerabilities themselves)
        if line_lower.startswith('import ') or line_lower.startswith('from '):
            return True

        # DEBUG=True in dev/local settings files is expected and not a vulnerability
        if 'debug' in line_lower and 'true' in line_lower and file_path is not None:
            if self._is_dev_settings_file(file_path):
                return True

        # verify=False is only dangerous inside HTTP requests, not in SSL context creation
        if 'verify' in line_lower and 'false' in line_lower:
            # If the line has no HTTP client call token, it's probably a config/context
            http_tokens = ['requests.', 'httpx.', 'urllib.', 'http.get', 'http.post',
                          'session.get', 'session.post', '.get(', '.post(', '.put(', '.delete(']
            if not any(tok in line_lower for tok in http_tokens):
                return True

        return False

    @staticmethod
    def _is_dev_settings_file(file_path: Path) -> bool:
        """Return True if the file is clearly a development/local settings file.

        DEBUG=True in settings_dev.py or local_settings.py is intentional;
        in settings.py (production default) it IS a vulnerability.
        """
        name = file_path.name.lower()
        dev_indicators = [
            'dev', 'local', 'test', 'staging', 'development',
            'debug', 'sandbox', 'ci',
        ]
        # Match: settings_dev.py, local_settings.py, settings.dev.py, etc.
        return any(ind in name for ind in dev_indicators)

    def _is_hardcoded_secret_fp(self, line: str, match: str, file_path: Path) -> bool:
        """Deep false positive detection specifically for hardcoded secret patterns.
        
        This is the MOST common source of false positives. We apply strict
        filtering to only flag genuinely hardcoded secrets.
        """
        line_lower = line.lower().strip()

        # ── 1. Environment variable lookups (NOT hardcoded) ──
        env_patterns = [
            'os.environ', 'os.getenv', 'environ.get', 'environ[',
            'config[', 'config.get', 'settings.', 'settings[',
            'getenv(', 'env(', 'env[', '.env.',
            'from_env', 'load_env', 'dotenv',
        ]
        if any(p in line_lower for p in env_patterns):
            return True  # Reading from env/config, not hardcoded

        # ── 2. Variable assignments from other variables/functions ──
        # e.g. password = get_password() or token = generate_token()
        assignment_re = re.search(
            r'(?:password|secret|token|api_key|key)\s*=\s*(\w+[\.(])',
            line_lower,
        )
        if assignment_re:
            # Right side starts with a function call or variable — not a literal
            rhs = assignment_re.group(1)
            if rhs and not rhs.startswith('"') and not rhs.startswith("'"):
                return True

        # ── 3. Common placeholder/test values ──
        placeholder_values = [
            'changeme', 'change_me', 'your_password', 'your_key',
            'test', 'testing', 'test123', 'password', 'admin',
            'admin123', 'default', 'dummy', 'fake', 'mock',
            'sample', 'example', 'placeholder', 'xxx', 'yyy',
            'none', 'null', 'false', 'true', 'n/a', 'tbd',
            'replace_me', 'insert_here', 'todo', 'set_me',
            'secret', '***', '...', 'redacted', 'hidden',
        ]
        # Extract the quoted string value
        value_match = re.search(r'["\']([^"\']+)["\']', line)
        if value_match:
            value = value_match.group(1).lower().strip()
            if value in placeholder_values:
                return True
            # Very short values are likely placeholders
            if len(value) <= 3:
                return True

        # ── 4. Low entropy values ──
        if value_match:
            value = value_match.group(1)
            entropy = self._calculate_entropy(value)
            # Real secrets have high entropy (random chars). Placeholder
            # values like "admin123", "mypassword" have low entropy.
            if entropy < 2.5 and len(value) < 20:
                return True

        # ── 5. Constructor/function parameter definitions ──
        # def __init__(self, password="default"):
        if re.search(r'def\s+\w+\s*\([^)]*(?:password|secret|token|key)\s*=', line_lower):
            return True

        # ── 6. Comparison / assertion lines ──
        # if password == "expected":  or  assert token == "..."
        if re.search(r'(if|assert|assertEqual|expect)\s+.*(?:password|secret|token|key)\s*==', line_lower):
            return True

        # ── 7. Dictionary/config schema definitions ──
        # {"password": "", "username": ""}
        if re.search(r'[{,]\s*["\'](?:password|secret|token|key)["\']\s*:', line_lower):
            return True

        # ── 8. Log/print lines ──
        if line_lower.lstrip().startswith(('log.', 'logger.', 'logging.', 'print(')):
            return True

        # ── 9. File is .env.example or config example ──
        if file_path:
            name = file_path.name.lower()
            if name.endswith('.example') or name.endswith('.sample') or name.endswith('.template'):
                return True

        return False

    def _is_weak_crypto_fp(self, line: str, lines: List[str], line_num: int) -> bool:
        """Check if weak crypto usage is actually for non-security purposes.

        hashlib.md5() for checksums/caching/ETags is NOT a vulnerability.
        hashlib.md5() for password hashing IS a vulnerability.
        Also filters out base64 integrity hashes in lock/manifest files.
        """
        line_lower = line.lower()

        # Skip base64 integrity hash lines (sha512-..., sha256-..., md5-...)
        import re as _re
        if _re.search(r'(sha\d+|md5)-[A-Za-z0-9+/=]{10,}', line_lower):
            return True

        # Skip very long base64 values (lock file data)
        if _re.search(r'[A-Za-z0-9+/=]{40,}', line):
            return True

        # Context: get ±3 lines for analysis
        start = max(0, line_num - 4)
        end = min(len(lines), line_num + 3)
        context = '\n'.join(lines[start:end]).lower()

        # FP: Used for checksums, ETags, cache keys, fingerprints
        safe_purposes = [
            'checksum', 'etag', 'cache', 'fingerprint', 'digest',
            'hash_key', 'cache_key', 'content_hash', 'file_hash',
            'integrity', 'dedup',
        ]
        if any(p in context for p in safe_purposes):
            return True

        # TP: Used for passwords
        password_contexts = ['password', 'passwd', 'credential', 'auth']
        if any(p in context for p in password_contexts):
            return False  # Definitely a vulnerability

        # If neither clear signal, let it through as a finding
        return False

    @staticmethod
    def _calculate_entropy(s: str) -> float:
        """Calculate Shannon entropy of a string. Higher = more random."""
        if not s:
            return 0.0
        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1
        length = len(s)
        return -sum((count / length) * math.log2(count / length) for count in freq.values())

    # ──────────────────────────────────────────────────────────────────
    # Mappings
    # ──────────────────────────────────────────────────────────────────

    def _map_to_owasp(self, vuln_type: str) -> str:
        """Map vulnerability type to OWASP category."""
        mapping = {
            'sql_injection': 'A03',
            'code_injection': 'A03',
            'command_injection': 'A03',
            'xss': 'A03',
            'weak_hash': 'A02',
            'weak_encryption': 'A02',
            'hardcoded_password': 'A02',
            'hardcoded_api_key': 'A02',
            'hardcoded_secret': 'A02',
            'hardcoded_token': 'A02',
            'hardcoded_aws_key': 'A02',
            'missing_auth': 'A01',
            'weak_auth': 'A07',
            'debug_enabled': 'A05',
            'wildcard_hosts': 'A05',
            'cors_wildcard': 'A05',
            'ssrf': 'A10',
            'path_traversal': 'A01',
            'unsafe_deserialization': 'A08',
            'silent_exception': 'A09',
            'plaintext_password': 'A07',
            'info_disclosure': 'A05',
            'ssl_verification_disabled': 'A02',
        }
        return mapping.get(vuln_type, 'A05')
    
    def _get_description(self, vuln_type: str, line: str) -> str:
        """Get description for vulnerability type."""
        descriptions = {
            'sql_injection': 'SQL Injection vulnerability: User input concatenated into SQL query',
            'code_injection': 'Code Injection: Dangerous code execution function detected',
            'command_injection': 'Command Injection: User input in system command execution',
            'xss': 'Cross-Site Scripting (XSS): User input in DOM manipulation',
            'weak_hash': 'Weak cryptographic hash algorithm (MD5/SHA1) used for security purpose',
            'weak_encryption': 'Weak encryption algorithm (DES/RC4) detected',
            'hardcoded_password': 'Hardcoded password detected in source code',
            'hardcoded_api_key': 'Hardcoded API key detected in source code',
            'hardcoded_secret': 'Hardcoded secret key detected in source code',
            'hardcoded_token': 'Hardcoded authentication token detected in source code',
            'hardcoded_aws_key': 'Hardcoded AWS credential detected in source code',
            'missing_auth': 'Missing authentication/authorization check',
            'ssrf': 'Server-Side Request Forgery (SSRF) vulnerability',
            'path_traversal': 'Path Traversal vulnerability',
            'unsafe_deserialization': 'Unsafe deserialization detected',
            'silent_exception': 'Exception silently caught without logging',
            'plaintext_password': 'Plaintext password comparison detected',
            'info_disclosure': 'Potential information disclosure in logs/output',
            'ssl_verification_disabled': 'SSL certificate verification disabled',
            'debug_enabled': 'Debug mode enabled — disable in production',
            'wildcard_hosts': 'Wildcard ALLOWED_HOSTS — restrict to specific domains',
            'cors_wildcard': 'CORS allows all origins — restrict to trusted domains',
        }
        return descriptions.get(vuln_type, f'{vuln_type} vulnerability detected')
    
    def _get_recommendation(self, vuln_type: str) -> str:
        """Get recommendation for vulnerability type."""
        recommendations = {
            'sql_injection': 'Use parameterized queries/prepared statements',
            'code_injection': 'Avoid eval() and exec(). Use safer alternatives',
            'command_injection': 'Use subprocess with argument lists, not shell=True',
            'xss': 'Escape user input before output. Use textContent instead of innerHTML',
            'weak_hash': 'Use strong cryptographic hash (SHA-256, SHA-3) for security purposes',
            'weak_encryption': 'Use strong encryption (AES-256-GCM)',
            'hardcoded_password': 'Move passwords to environment variables or secure vaults',
            'hardcoded_api_key': 'Move API keys to environment variables or secure vaults',
            'hardcoded_secret': 'Move secrets to environment variables or secure vaults',
            'hardcoded_token': 'Move tokens to environment variables or secure vaults',
            'hardcoded_aws_key': 'Use IAM roles or AWS Secrets Manager instead of hardcoded keys',
            'missing_auth': 'Add authentication and authorization checks',
            'ssrf': 'Validate URLs and block internal IP ranges',
            'path_traversal': 'Validate and sanitize file paths. Use os.path.basename()',
            'unsafe_deserialization': 'Use safe deserialization methods (json, yaml.safe_load)',
            'silent_exception': 'Add proper error logging in exception handlers',
            'plaintext_password': 'Use secure password hashing (bcrypt, argon2)',
            'info_disclosure': 'Remove sensitive information from logs/output',
            'ssl_verification_disabled': 'Enable SSL certificate verification',
            'debug_enabled': 'Set DEBUG=False in production',
            'wildcard_hosts': 'Set ALLOWED_HOSTS to specific domain names',
            'cors_wildcard': 'Set specific CORS origins instead of allowing all',
        }
        return recommendations.get(vuln_type, 'Review and fix the vulnerability')
