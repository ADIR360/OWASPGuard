"""
Python SAST scanner with AST-based analysis and context awareness.
Detects injection vulnerabilities, crypto failures, and more.
Uses data flow analysis to reduce false positives.
"""
import ast
from pathlib import Path
from typing import List, Dict, Set, Optional
from core.rule_engine import RuleEngine
from core.file_loader import FileLoader
from core.context_analyzer import ContextAnalyzer
from core.ml_detector import MLVulnerabilityDetector
from core.severity_scorer import SeverityScorer
from core.remediation_fetcher import RemediationFetcher


class PythonScanner:
    """Scans Python code for security vulnerabilities."""
    
    def __init__(self, rule_engine: RuleEngine):
        """
        Initialize Python scanner.
        
        Args:
            rule_engine: Rule engine instance
        """
        self.rule_engine = rule_engine
        self.rules = rule_engine.get_rules_for_language('python')
        self.context_analyzer = ContextAnalyzer()
        self.ml_detector = MLVulnerabilityDetector()
        self.severity_scorer = SeverityScorer()
        self.remediation_fetcher = RemediationFetcher()
    
    def scan_file(self, file_path: Path) -> List[Dict]:
        """
        Scan a Python file for vulnerabilities.
        
        Args:
            file_path: Path to Python file
        
        Returns:
            List of findings
        """
        findings = []
        
        try:
            # Read file content
            file_loader = FileLoader(str(file_path.parent))
            content = file_loader.get_file_content(file_path)
            
            if not content:
                return findings
            
            # Phase 1: AST-based analysis (more accurate)
            try:
                tree = ast.parse(content, filename=str(file_path))
                ast_findings = self._analyze_ast(tree, file_path, content)
                
                # Filter false positives using context analysis + ML
                for finding in ast_findings:
                    context = self.context_analyzer.analyze_injection_context(
                        self._get_node_at_line(tree, finding['line_number']),
                        content,
                        file_path
                    )
                    
                    # Skip if false positive
                    if self.context_analyzer.is_false_positive(context, 'sql_injection'):
                        continue
                    
                    # ML-based validation for high accuracy
                    line_content = finding.get('line_content', '')
                    is_vuln, ml_confidence = self.ml_detector.detect_vulnerability(
                        line_content, 
                        {'function': context.function_name, 'file': str(file_path)},
                        'sql_injection'
                    )
                    
                    # ML validation - tuned for higher recall:
                    # keep almost all positives and only drop very low-confidence negatives
                    if is_vuln and ml_confidence >= 0.30:
                        finding['ml_confidence'] = ml_confidence
                        finding['confidence'] = 'high' if ml_confidence >= 0.9 else 'medium' if ml_confidence >= 0.8 else 'low'
                        
                        # Calculate numeric severity score (1-100)
                        severity_score = self.severity_scorer.calculate_severity_score(finding)
                        finding['severity_score'] = severity_score
                        finding['severity'] = self.severity_scorer.get_severity_level(severity_score)
                        
                        # Fetch online remediation (async to avoid blocking)
                        try:
                            remediation = self.remediation_fetcher.get_comprehensive_remediation(finding)
                            finding['remediation'] = remediation
                            finding['recommendation'] = self.remediation_fetcher.fetch_remediation(finding).get('recommendation', finding.get('recommendation', ''))
                        except:
                            # Fallback to default recommendation if fetch fails
                            finding['recommendation'] = finding.get('recommendation', 'Review and fix the vulnerability')
                        
                        findings.append(finding)
                    elif not is_vuln and ml_confidence < 0.20:
                        # Very low confidence negative - likely false positive, skip
                        continue
                    else:
                        # Medium confidence - include but mark as lower confidence
                        finding['ml_confidence'] = ml_confidence
                        finding['confidence'] = 'medium'
                        severity_score = self.severity_scorer.calculate_severity_score(finding)
                        finding['severity_score'] = severity_score
                        finding['severity'] = self.severity_scorer.get_severity_level(severity_score)
                        findings.append(finding)
            
            except SyntaxError:
                # Skip files with syntax errors
                pass
            
            # Phase 2: Regex-based rule matching (for patterns not caught by AST)
            for rule in self.rules:
                if rule.pattern_type == "regex":
                    rule_findings = self.rule_engine.match_rule(rule, content, file_path)
                    # Process each finding with ML validation
                    for finding in rule_findings:
                        # Skip obvious false positives
                        if not self._is_likely_vulnerable(finding, content, file_path):
                            continue
                        
                        # Apply ML validation to regex findings too
                        line_content = finding.get('line_content', '')
                        vuln_type = self._determine_vuln_type(rule.id)
                        
                        if vuln_type:
                            is_vuln, ml_confidence = self.ml_detector.detect_vulnerability(
                                line_content,
                                {'file': str(file_path), 'rule_id': rule.id},
                                vuln_type
                            )
                            
                            # Include if ML confirms or if confidence is not extremely low
                            if is_vuln or ml_confidence >= 0.30:
                                finding['ml_confidence'] = ml_confidence
                                finding['confidence'] = 'high' if ml_confidence >= 0.9 else 'medium' if ml_confidence >= 0.8 else 'low'
                                
                                # Calculate severity
                                severity_score = self.severity_scorer.calculate_severity_score(finding)
                                finding['severity_score'] = severity_score
                                finding['severity'] = self.severity_scorer.get_severity_level(severity_score)
                                
                                # Add remediation
                                try:
                                    remediation = self.remediation_fetcher.get_comprehensive_remediation(finding)
                                    finding['remediation'] = remediation
                                except:
                                    pass
                                
                                findings.append(finding)
                        else:
                            # No ML validation available, include with basic scoring
                            severity_score = self.severity_scorer.calculate_severity_score(finding)
                            finding['severity_score'] = severity_score
                            finding['severity'] = self.severity_scorer.get_severity_level(severity_score)
                            findings.append(finding)
            
        except Exception as e:
            print(f"[!] Error scanning {file_path}: {e}")
        
        return findings
    
    def _analyze_ast(self, tree: ast.AST, file_path: Path, content: str) -> List[Dict]:
        """
        Analyze AST for injection vulnerabilities.

        Args:
            tree: Parsed AST
            file_path: Path to file
            content: File content

        Returns:
            List of AST-based findings
        """
        findings = []

        class InjectionVisitor(ast.NodeVisitor):
            def __init__(self, file_path, content, context_analyzer, tree):
                self.file_path = file_path
                self.content = content
                self.context_analyzer = context_analyzer
                self.findings = []
                self.user_input_vars: Set[str] = set()
                self._collect_user_inputs(tree)

            # ── Patterns that are DIRECTLY user-controlled ────────────────────
            _USER_SOURCE_ATTRS = {
                # Flask / Werkzeug
                'args', 'form', 'json', 'data', 'values',
                'cookies', 'headers', 'files', 'stream',
                # Django
                'GET', 'POST', 'body', 'META',
                # FastAPI / Starlette
                'query_params', 'path_params',
            }
            _USER_SOURCE_NAMES = {
                'request', 'req', 'request_data', 'user_input',
            }
            _ROUTE_ATTRS = {
                'route', 'get', 'post', 'put', 'delete', 'patch', 'head',
                'api_view', 'action',
            }

            def _is_user_source_node(self, node: ast.AST) -> bool:
                """Return True if node directly represents a user-controlled value."""
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id == 'input':
                        return True
                    if isinstance(node.func, ast.Attribute):
                        if node.func.attr in ('get', 'getlist', 'getall', 'getfirst'):
                            obj = node.func.value
                            if isinstance(obj, ast.Attribute):
                                if (obj.attr in self._USER_SOURCE_ATTRS and
                                        isinstance(obj.value, ast.Name) and
                                        obj.value.id in self._USER_SOURCE_NAMES):
                                    return True
                            elif isinstance(obj, ast.Name):
                                if obj.id in self._USER_SOURCE_NAMES:
                                    return True
                # request.args['x'], request.form['name']
                if isinstance(node, ast.Subscript):
                    v = node.value
                    if isinstance(v, ast.Attribute):
                        if (v.attr in self._USER_SOURCE_ATTRS and
                                isinstance(v.value, ast.Name) and
                                v.value.id in self._USER_SOURCE_NAMES):
                            return True
                    if isinstance(v, ast.Name) and v.id in self._USER_SOURCE_NAMES:
                        return True
                # request.json / request.data / request.body (bare attr)
                if isinstance(node, ast.Attribute):
                    if (node.attr in self._USER_SOURCE_ATTRS and
                            isinstance(node.value, ast.Name) and
                            node.value.id in self._USER_SOURCE_NAMES):
                        return True
                # sys.argv[n]
                if isinstance(node, ast.Subscript):
                    v = node.value
                    if isinstance(v, ast.Attribute):
                        if (v.attr == 'argv' and isinstance(v.value, ast.Name) and
                                v.value.id == 'sys'):
                            return True
                return False

            def _collect_user_inputs(self, tree: ast.AST):
                """Walk AST and mark every variable that receives user-controlled data."""
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for deco in node.decorator_list:
                            is_route = False
                            if isinstance(deco, ast.Call):
                                if isinstance(deco.func, ast.Attribute):
                                    if deco.func.attr in self._ROUTE_ATTRS:
                                        is_route = True
                                elif isinstance(deco.func, ast.Name):
                                    if deco.func.id in self._ROUTE_ATTRS:
                                        is_route = True
                            elif isinstance(deco, ast.Attribute):
                                if deco.attr in self._ROUTE_ATTRS:
                                    is_route = True
                            if is_route:
                                for arg in node.args.args:
                                    if arg.arg not in ('self', 'cls'):
                                        self.user_input_vars.add(arg.arg)

                    if isinstance(node, ast.Assign):
                        if self._is_user_source_node(node.value):
                            for target in node.targets:
                                if isinstance(target, ast.Name):
                                    self.user_input_vars.add(target.id)
                                elif isinstance(target, ast.Tuple):
                                    for elt in target.elts:
                                        if isinstance(elt, ast.Name):
                                            self.user_input_vars.add(elt.id)
                        else:
                            rhs_names = {n.id for n in ast.walk(node.value)
                                         if isinstance(n, ast.Name)}
                            if rhs_names & self.user_input_vars:
                                for target in node.targets:
                                    if isinstance(target, ast.Name):
                                        self.user_input_vars.add(target.id)

                    elif isinstance(node, ast.AnnAssign) and node.value:
                        if self._is_user_source_node(node.value):
                            if isinstance(node.target, ast.Name):
                                self.user_input_vars.add(node.target.id)

            def _is_user_controlled(self, node: ast.AST) -> bool:
                """Recursively check if an AST subtree carries user-controlled data."""
                if isinstance(node, ast.Name):
                    return node.id in self.user_input_vars
                if isinstance(node, ast.BinOp):
                    return (self._is_user_controlled(node.left) or
                            self._is_user_controlled(node.right))
                if isinstance(node, ast.JoinedStr):
                    return any(self._is_user_controlled(v) for v in node.values
                               if isinstance(v, ast.FormattedValue))
                if isinstance(node, ast.FormattedValue):
                    return self._is_user_controlled(node.value)
                if isinstance(node, ast.Call):
                    if self._is_user_source_node(node):
                        return True
                    if any(self._is_user_controlled(a) for a in node.args):
                        return True
                    if any(self._is_user_controlled(kw.value) for kw in node.keywords):
                        return True
                if isinstance(node, ast.Attribute):
                    return self._is_user_controlled(node.value) or self._is_user_source_node(node)
                if isinstance(node, ast.Subscript):
                    return (self._is_user_controlled(node.value) or
                            self._is_user_controlled(node.slice) or
                            self._is_user_source_node(node))
                return False

            def _make_finding(self, node, rule_id, description,
                              recommendation, severity='HIGH', vuln_type=None):
                line_num = node.lineno
                lines = self.content.split('\n')
                line_content = lines[line_num - 1] if line_num <= len(lines) else ''
                return {
                    'rule_id': rule_id,
                    'line_number': line_num,
                    'line_content': line_content.strip(),
                    'match': description,
                    'file_path': str(self.file_path),
                    'severity': severity,
                    'owasp_category': 'A03',
                    'description': description,
                    'recommendation': recommendation,
                    'confidence': 'high',
                    'exploitability': 'high',
                    'type': vuln_type or (rule_id.split('-')[1].lower() if '-' in rule_id else 'injection'),
                }

            def visit_Call(self, node):
                # ── SQL Injection ─────────────────────────────────────────────
                if isinstance(node.func, ast.Attribute):
                    if node.func.attr in ('execute', 'executemany', 'executescript',
                                          'raw', 'query'):
                        for arg in node.args:
                            if self._is_user_controlled(arg):
                                is_param = (len(node.args) > 1 and
                                            isinstance(node.args[1],
                                                       (ast.List, ast.Tuple, ast.Dict)))
                                if not is_param:
                                    self.findings.append(self._make_finding(
                                        node, 'A03-SQLI-AST-001',
                                        'SQL Injection: user-controlled data in execute() without parameterization',
                                        "Use cursor.execute('SELECT * FROM t WHERE id=%s', [user_id])",
                                        vuln_type='sql_injection'
                                    ))
                                break

                    # ── Command Injection ─────────────────────────────────────
                    elif node.func.attr in ('system', 'popen'):
                        for arg in node.args:
                            if self._is_user_controlled(arg):
                                self.findings.append(self._make_finding(
                                    node, 'A03-CMD-AST-001',
                                    'Command Injection: user-controlled data in os.system/os.popen',
                                    'Use subprocess.run([cmd, arg], shell=False).',
                                    severity='CRITICAL', vuln_type='command_injection'
                                ))
                                break

                    elif node.func.attr in ('call', 'run', 'check_output',
                                            'check_call', 'Popen'):
                        has_shell = any(
                            isinstance(kw.value, ast.Constant) and
                            kw.value.value is True and kw.arg == 'shell'
                            for kw in node.keywords
                        )
                        if has_shell:
                            for arg in node.args:
                                if self._is_user_controlled(arg):
                                    self.findings.append(self._make_finding(
                                        node, 'A03-CMD-AST-002',
                                        'Command Injection: user-controlled data in subprocess(shell=True)',
                                        'Set shell=False and pass a list of arguments.',
                                        severity='CRITICAL', vuln_type='command_injection'
                                    ))
                                    break

                    # ── Path Traversal ────────────────────────────────────────
                    elif node.func.attr in ('send_file', 'send_from_directory',
                                            'FileResponse', 'read_text', 'read_bytes'):
                        for arg in node.args:
                            if self._is_user_controlled(arg):
                                self.findings.append(self._make_finding(
                                    node, 'A03-PATH-AST-001',
                                    'Path Traversal: user-controlled path in file function',
                                    'Use secure_filename() and restrict to a safe base directory.',
                                    vuln_type='path_traversal'
                                ))
                                break

                    # ── SSTI ──────────────────────────────────────────────────
                    elif node.func.attr == 'render_template_string':
                        for arg in node.args:
                            if self._is_user_controlled(arg):
                                self.findings.append(self._make_finding(
                                    node, 'A03-SSTI-AST-001',
                                    'SSTI: user-controlled string in render_template_string()',
                                    'Use render_template() with static template files only.',
                                    severity='CRITICAL', vuln_type='ssti'
                                ))
                                break

                    # ── Insecure Deserialization ──────────────────────────────
                    elif node.func.attr in ('loads', 'load'):
                        obj_name = (node.func.value.id
                                    if isinstance(node.func.value, ast.Name) else '')
                        if obj_name in ('pickle', 'yaml', 'marshal', 'shelve'):
                            for arg in node.args:
                                if self._is_user_controlled(arg):
                                    self.findings.append(self._make_finding(
                                        node, 'A03-DESER-AST-001',
                                        f'Insecure Deserialization: user input in {obj_name}.loads()',
                                        'Never deserialize untrusted data. Use yaml.safe_load() for YAML.',
                                        severity='CRITICAL', vuln_type='deserialization'
                                    ))
                                    break

                # ── open() with user input ────────────────────────────────────
                elif isinstance(node.func, ast.Name) and node.func.id == 'open':
                    for arg in node.args:
                        if self._is_user_controlled(arg):
                            self.findings.append(self._make_finding(
                                node, 'A03-PATH-AST-002',
                                'Path Traversal: user-controlled data in open()',
                                'Validate paths with os.path.realpath() and check within allowed directory.',
                                vuln_type='path_traversal'
                            ))
                            break

                # ── eval/exec with user input ─────────────────────────────────
                elif isinstance(node.func, ast.Name) and node.func.id in ('eval', 'exec'):
                    for arg in node.args:
                        if self._is_user_controlled(arg):
                            self.findings.append(self._make_finding(
                                node, 'A03-CODE-AST-001',
                                f'Code Injection: user-controlled data in {node.func.id}()',
                                'Never pass user input to eval() or exec().',
                                severity='CRITICAL', vuln_type='code_injection'
                            ))
                            break

                self.generic_visit(node)

        visitor = InjectionVisitor(file_path, content, self.context_analyzer, tree)
        visitor.visit(tree)

        return visitor.findings

    
    def _get_node_at_line(self, tree: ast.AST, line_num: int) -> Optional[ast.AST]:
        """Get AST node at specific line number."""
        for node in ast.walk(tree):
            if hasattr(node, 'lineno') and node.lineno == line_num:
                return node
        return None
    
    def _is_likely_vulnerable(self, finding: Dict, content: str, file_path: Path) -> bool:
        """Check if finding is likely a real vulnerability (not false positive)."""
        line_content = finding.get('line_content', '').lower()
        
        # Skip if it's a comment
        if line_content.strip().startswith('#'):
            return False
        
        # Skip if it's a test file (but be less strict)
        if 'test' in file_path.name.lower() and 'test_' in line_content:
            # Only skip obvious test patterns
            if 'test_' in line_content or 'mock' in line_content:
                return False
        
        # Check for obvious false positives (but be less aggressive)
        false_positive_patterns = [
            'example', 'todo', 'fixme', 'xxx', 'placeholder',
        ]
        
        # Only skip if it's clearly a comment or example
        for pattern in false_positive_patterns:
            if pattern in line_content and ('#' in line_content or '//' in line_content):
                return False
        
        return True
    
    def _determine_vuln_type(self, rule_id: str) -> Optional[str]:
        """Determine vulnerability type from rule ID."""
        rule_lower = rule_id.lower()
        
        if 'sql' in rule_lower or 'sqli' in rule_lower:
            return 'sql_injection'
        elif 'xss' in rule_lower:
            return 'xss'
        elif 'command' in rule_lower or 'cmd' in rule_lower:
            return 'command_injection'
        elif 'path' in rule_lower or 'traversal' in rule_lower:
            return 'path_traversal'
        elif 'crypto' in rule_lower or 'md5' in rule_lower or 'sha1' in rule_lower:
            return 'crypto_weak'
        
        return None

