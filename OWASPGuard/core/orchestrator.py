"""
Scan orchestrator - coordinates all scanners and manages scan workflow.
This is the main controller for the entire scanning process.
"""
import os
import re
import time
from pathlib import Path
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.file_loader import FileLoader
from core.rule_engine import RuleEngine
from core.owasp_mapper import OWASPMapper
from core.risk_engine import RiskEngine
from core.severity_scorer import SeverityScorer
from core.remediation_fetcher import RemediationFetcher
from core.incremental_scanner import IncrementalScanner
from core.parallel_scanner import ParallelScanner
from scanners.semgrep_scanner import SemgrepScanner

SCAN_COMPONENTS = ("sast", "sca", "secrets", "cicd", "iac", "gnn")
GNN_FILTERABLE_SCAN_TYPES = frozenset({
    "SAST",
    "SEMGREP",
    "CONTEXT",
    "TAINT",
    "XFILE_TAINT",
})

# Try to import taint analysis
try:
    from scanners.taint_analysis import run_taint_analysis
    TAINT_AVAILABLE = True
except ImportError:
    TAINT_AVAILABLE = False
    run_taint_analysis = None

# Try to import cross-file taint engine
try:
    from scanners.cross_file_taint import run_cross_file_taint
    CROSS_FILE_TAINT_AVAILABLE = True
except ImportError:
    CROSS_FILE_TAINT_AVAILABLE = False
    run_cross_file_taint = None

# Try to import entropy scanner
try:
    from scanners.entropy_scanner import EntropyScanner
    ENTROPY_AVAILABLE = True
except ImportError:
    ENTROPY_AVAILABLE = False
    EntropyScanner = None

# Try to import CI/CD scanner
try:
    from scanners.cicd_scanner import CICDScanner
    CICD_AVAILABLE = True
except ImportError:
    CICD_AVAILABLE = False
    CICDScanner = None

# Try to import IaC scanner
try:
    from scanners.iac_scanner import IaCScanner
    IAC_AVAILABLE = True
except ImportError:
    IAC_AVAILABLE = False
    IaCScanner = None

# Try to import GNN scanner
try:
    from core.gnn.gnn_scanner import scan_directory_gnn, GNN_ENABLED
    GNN_AVAILABLE = True
except ImportError:
    GNN_AVAILABLE = False
    GNN_ENABLED = False
    scan_directory_gnn = None

# Try to import context-aware scanner
try:
    from scanners.context_patterns import run_context_analysis
    CONTEXT_AVAILABLE = True
except ImportError:
    CONTEXT_AVAILABLE = False
    run_context_analysis = None
import sys
from pathlib import Path

# Add project root to path for imports
project_root = Path(__file__).parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

try:
    from scanners.sast.python_scanner import PythonScanner
    from scanners.sast.js_scanner import JavaScriptScanner
    from scanners.sast.java_scanner import JavaScanner
    from scanners.comprehensive_scanner import ComprehensiveScanner
    from scanners.sca.dependency_parser import DependencyParser
    from scanners.sca.cve_matcher import CVEMatcher
    from scanners.config_scan.secrets_scanner import SecretsScanner
    from scanners.config_scan.env_scanner import EnvScanner
    # OWASP Top 10 scanners
    from scanners.owasp import (
        AccessControlScanner, CryptoScanner, InjectionScanner,
        InsecureDesignScanner, SecurityMisconfigurationScanner,
        AuthenticationFailuresScanner, DataIntegrityScanner,
        LoggingFailuresScanner, SSRFScanner
    )
    OWASP_SCANNERS_AVAILABLE = True
except ImportError as e:
    print(f"[!] Warning: Could not import scanners: {e}")
    PythonScanner = None
    JavaScriptScanner = None
    JavaScanner = None
    ComprehensiveScanner = None
    DependencyParser = None
    CVEMatcher = None
    SecretsScanner = None
    EnvScanner = None
    OWASP_SCANNERS_AVAILABLE = False
    AccessControlScanner = None
    CryptoScanner = None
    InjectionScanner = None
    InsecureDesignScanner = None
    SecurityMisconfigurationScanner = None
    AuthenticationFailuresScanner = None
    DataIntegrityScanner = None
    LoggingFailuresScanner = None
    SSRFScanner = None

# ── jinject: AST taint-tracking injection scanner (primary SAST layer) ────────
try:
    from core.jinject_scanner import OWASPGuardJinjectScanner
    JINJECT_AVAILABLE = True
except ImportError as e:
    print(f"[!] Warning: jinject_scanner not available: {e}")
    OWASPGuardJinjectScanner = None
    JINJECT_AVAILABLE = False


class ScanOrchestrator:
    """Orchestrates the entire scanning process."""
    
    def __init__(
        self,
        project_path: str,
        languages: List[str] = None,
        max_workers: int = 4,
        use_online_cve: bool = True,
        components: Optional[set[str]] = None,
    ):
        """
        Initialize scan orchestrator.
        
        Args:
            project_path: Path to project to scan
            languages: List of languages to scan
            max_workers: Maximum number of worker threads
            use_online_cve: Whether to fetch CVE data from online sources
            components: Optional subset of scanners to initialize for a component scan
        """
        self.project_path = project_path
        self.languages = languages or ['python', 'javascript']
        self.max_workers = max_workers
        self.use_online_cve = use_online_cve
        self.components = frozenset(components) if components is not None else None

        def enabled(component: str) -> bool:
            return self.components is None or component in self.components
        
        # Initialize components
        self.file_loader = FileLoader(project_path, languages)
        self.rule_engine = RuleEngine()
        self.owasp_mapper = OWASPMapper()
        self.risk_engine = RiskEngine()
        
        # Initialize scanners
        if enabled('sast') and PythonScanner:
            self.python_scanner = PythonScanner(self.rule_engine) if 'python' in self.languages else None
        else:
            self.python_scanner = None

        if enabled('sast') and JavaScriptScanner:
            self.js_scanner = JavaScriptScanner(self.rule_engine) if 'javascript' in self.languages else None
        else:
            self.js_scanner = None

        # Java scanner (covers Spring Boot, Jakarta EE, Android)
        if enabled('sast') and JavaScanner:
            self.java_scanner = JavaScanner() if 'java' in self.languages else None
        else:
            self.java_scanner = None

        # ── jinject: PRIMARY injection/taint scanner ─────────────────────────
        if enabled('sast') and JINJECT_AVAILABLE and OWASPGuardJinjectScanner:
            try:
                self.jinject_scanner = OWASPGuardJinjectScanner()
                print("[*] jinject AST taint scanner: ACTIVE")
            except Exception as e:
                print(f"[!] jinject init failed: {e}")
                self.jinject_scanner = None
        else:
            self.jinject_scanner = None

        self.semgrep_scanner = SemgrepScanner() if enabled('sast') else None

        # Comprehensive scanner for maximum coverage
        if enabled('sast') and ComprehensiveScanner:
            try:
                self.comprehensive_scanner = ComprehensiveScanner(self.rule_engine)
            except:
                self.comprehensive_scanner = None
        else:
            self.comprehensive_scanner = None
        
        if enabled('sca') and DependencyParser:
            self.dependency_parser = DependencyParser()
        else:
            self.dependency_parser = None
        
        if enabled('sca') and CVEMatcher:
            self.cve_matcher = CVEMatcher(use_online=self.use_online_cve)
        else:
            self.cve_matcher = None
        
        if enabled('secrets') and SecretsScanner:
            self.secrets_scanner = SecretsScanner(self.rule_engine)
        else:
            self.secrets_scanner = None
        
        if enabled('secrets') and EnvScanner:
            self.env_scanner = EnvScanner(self.rule_engine)
        else:
            self.env_scanner = None
        
        # Results storage
        self.findings: List[Dict] = []
        self.gnn_findings: List[Dict] = []
        self.gnn_filtered_findings: List[Dict] = []
        self.scan_stats = {
            'files_scanned': 0,
            'findings_count': 0,
            'scan_duration': 0.0,
            'semgrep_findings_count': 0,
            'semgrep_errors_count': 0,
        }
        
        # Incremental scanning (disabled by default to ensure full coverage)
        self.incremental_scanner = IncrementalScanner()
        self.use_incremental = False
        
        # Parallel scanning
        self.parallel_scanner = ParallelScanner(max_workers=self.max_workers)
        
        # Entropy scanner
        if (enabled('sast') or enabled('secrets')) and ENTROPY_AVAILABLE and EntropyScanner:
            self.entropy_scanner = EntropyScanner()
        else:
            self.entropy_scanner = None
        
        # CI/CD scanner
        if enabled('cicd') and CICD_AVAILABLE and CICDScanner:
            self.cicd_scanner = CICDScanner()
        else:
            self.cicd_scanner = None
        
        # IaC scanner
        if enabled('iac') and IAC_AVAILABLE and IaCScanner:
            self.iac_scanner = IaCScanner()
        else:
            self.iac_scanner = None
        
        # Severity scorer and remediation fetcher
        from core.severity_scorer import SeverityScorer
        from core.remediation_fetcher import RemediationFetcher
        self.severity_scorer = SeverityScorer()
        self.remediation_fetcher = RemediationFetcher()
        
        # Initialize OWASP Top 10 scanners
        if enabled('sast') and OWASP_SCANNERS_AVAILABLE:
            self.owasp_scanners = {
                'A01': AccessControlScanner() if AccessControlScanner else None,
                'A02': CryptoScanner() if CryptoScanner else None,
                'A03': InjectionScanner() if InjectionScanner else None,
                'A04': InsecureDesignScanner() if InsecureDesignScanner else None,
                'A05': SecurityMisconfigurationScanner() if SecurityMisconfigurationScanner else None,
                'A07': AuthenticationFailuresScanner() if AuthenticationFailuresScanner else None,
                'A08': DataIntegrityScanner() if DataIntegrityScanner else None,
                'A09': LoggingFailuresScanner() if LoggingFailuresScanner else None,
                'A10': SSRFScanner() if SSRFScanner else None,
            }
        else:
            self.owasp_scanners = {}
        
        # ML Classifier
        self.ml_classifier = None
        if enabled('sast'):
            try:
                from core.ml_classifier import VulnerabilityClassifier
                self.ml_classifier = VulnerabilityClassifier()
            except ImportError:
                self.ml_classifier = None

        # GNN scanner (feature-flagged; enabled via OWASPGUARD_GNN_ENABLED=true)
        self._gnn_enabled = GNN_AVAILABLE and (
            GNN_ENABLED
            or os.getenv("OWASPGUARD_GNN_ENABLED", "false").lower() == "true"
            or (self.components is not None and "gnn" in self.components)
        )

    def scan_component(
        self,
        component: str,
        prior_findings: Optional[List[Dict]] = None,
    ) -> Dict:
        """Run one scanner component without invoking the remaining pipeline stages."""
        component_methods = {
            'sast': self._run_sast_component,
            'sca': self._run_sca_scan,
            'secrets': self._run_config_scan,
            'cicd': self._run_cicd_scan,
            'iac': self._run_iac_scan,
            'gnn': self._run_gnn_scan,
        }
        if component not in component_methods:
            raise ValueError(f"Unsupported scan component: {component}")

        if self.components is not None and component not in self.components:
            raise ValueError(f"Component {component} was not enabled during initialization")
        if component == 'gnn' and not self._gnn_enabled:
            raise RuntimeError("GNN is disabled; set OWASPGUARD_GNN_ENABLED=true before running the scan")

        self.findings = list(prior_findings or [])
        start_time = time.time()
        print(f"[*] Running {component.upper()} scan on {self.project_path}")
        component_methods[component]()
        if component == 'sca' and self.cve_matcher and self.cve_matcher.osv_db:
            self.scan_stats["osv_update_status"] = self.cve_matcher.osv_db.update_status
        self._post_process_findings()
        self.scan_stats['scan_duration'] = time.time() - start_time
        self.scan_stats['findings_count'] = len(self.findings)
        return {
            'findings': self.findings,
            'suppressed_findings': list(self.gnn_filtered_findings),
            'stats': self.scan_stats,
            'categorized': self.owasp_mapper.categorize_findings(self.findings),
        }

    def scan_components(self, components: List[str]) -> Dict:
        """Run selected scanner components in pipeline order, then verify findings."""
        requested = set(components)
        if not requested:
            raise ValueError("At least one scan component must be selected")
        unsupported = requested.difference(SCAN_COMPONENTS)
        if unsupported:
            raise ValueError(f"Unsupported scan components: {', '.join(sorted(unsupported))}")

        ordered_components = [component for component in SCAN_COMPONENTS if component in requested]
        start_time = time.time()
        prior_findings = []
        for component in ordered_components:
            self.scan_component(component, prior_findings=prior_findings)
            prior_findings = self.findings

        self._run_ai_verification()
        self.scan_stats["scan_duration"] = time.time() - start_time
        self.scan_stats["findings_count"] = len(self.findings)
        return {
            "findings": self.findings,
            "suppressed_findings": list(self.gnn_filtered_findings),
            "stats": self.scan_stats,
            "categorized": self.owasp_mapper.categorize_findings(self.findings),
        }

    def _run_sast_component(self) -> None:
        self._run_cross_file_taint_scan()
        self._run_sast_scan()
    
    def scan(self) -> Dict:
        """
        Execute full scan of the project.
        
        Returns:
            Dictionary containing scan results and statistics
        """
        start_time = time.time()
        
        print(f"[*] Starting scan of {self.project_path}")
        print(f"[*] Languages: {', '.join(self.languages)}")
        
        # Phase 0: Cross-file taint analysis (project-wide data flow)
        print("\n[*] Phase 0: Cross-File Taint Analysis")
        self._run_cross_file_taint_scan()
        
        # Phase 1: SAST Scanning
        print("\n[*] Phase 1: Static Code Analysis (SAST)")
        self._run_sast_scan()
        
        # Phase 2: SCA Scanning
        print("\n[*] Phase 2: Software Composition Analysis (SCA)")
        self._run_sca_scan()
        
        # Phase 3: Configuration Scanning
        print("\n[*] Phase 3: Configuration & Secrets Scanning")
        self._run_config_scan()
        
        # Phase 4: Post-processing (OWASP mapping, severity, dedup — NO AI yet)
        print("\n[*] Phase 4: Post-processing findings")
        self._post_process_findings()
        
        # Phase 5: CI/CD Pipeline Scanning
        print("\n[*] Phase 5: CI/CD Pipeline Scanning")
        self._run_cicd_scan()
        
        # Phase 6: Infrastructure-as-Code Scanning
        print("\n[*] Phase 6: Infrastructure-as-Code Scanning")
        self._run_iac_scan()

        # Phase 7: GNN Structural Taint Analysis
        print("\n[*] Phase 7: GNN Structural Taint Analysis")
        self._run_gnn_scan()

        # Phase 8: AI Verification (runs on ALL findings from ALL phases)
        print("\n[*] Phase 8: AI Verification")
        self._run_ai_verification()
        
        scan_duration = time.time() - start_time
        self.scan_stats['scan_duration'] = scan_duration
        self.scan_stats['findings_count'] = len(self.findings)
        
        print(f"\n[+] Scan complete: {len(self.findings)} findings in {scan_duration:.2f}s")
        
        return {
            'findings': self.findings,
            'suppressed_findings': list(self.gnn_filtered_findings),
            'stats': self.scan_stats,
            'categorized': self.owasp_mapper.categorize_findings(self.findings)
        }
    
    def _run_sast_scan(self):
        """Run SAST scanners on source code files."""
        all_files = list(self.file_loader.get_files())
        
        # Use incremental scanning if enabled
        if self.use_incremental:
            file_extensions = {'.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.go'}
            changed_files = self.incremental_scanner.get_changed_files(
                Path(self.project_path),
                file_extensions
            )
            
            if changed_files:
                files = list(changed_files)
                cache_stats = self.incremental_scanner.get_cache_stats()
                print(f"[*] Incremental scan: {len(files)} changed files (cached: {cache_stats['cached_files']})")
            else:
                files = []
                print("[*] No changed files detected - skipping SAST scan")
        else:
            files = all_files
        
        self.scan_stats['files_scanned'] = len(files)
        
        if not files:
            # Diagnostic: log why 0 files were found
            print(f"[!] SAST: 0 scannable files found in {self.project_path}")
            print(f"    Allowed extensions: {self.file_loader.allowed_extensions}")
            print(f"    Languages: {self.languages}")
            # Try listing what's actually in the directory for debugging
            try:
                from pathlib import Path as _P
                all_in_dir = list(_P(self.project_path).rglob('*'))
                source_files = [f for f in all_in_dir if f.is_file() and f.suffix in {'.py', '.js', '.jsx', '.ts', '.tsx', '.java', '.go', '.rb', '.php', '.c', '.cpp', '.cs', '.sh'}]
                print(f"    Total files in dir: {len(all_in_dir)}, Source files: {len(source_files)}")
                if source_files:
                    print(f"    Sample source files: {[str(f.name) for f in source_files[:5]]}")
            except Exception:
                pass
            self._run_semgrep_scan()
            return
        
        print(f"[*] Scanning {len(files)} files...")
        
        # Use parallel scanner for faster processing
        def scan_single_file(file_path: Path) -> List[Dict]:
            """Scan a single file with all available scanners"""
            findings = []

            # ── Layer 0: jinject AST taint scanner (PRIMARY — runs first) ────
            # Covers: SQLi, CMDi, CodeInjection, PathTraversal, SSTI, Deser,
            #         SSRF, OpenRedirect, LDAP, XXE, NoSQL, XSS, HeaderInject
            if self.jinject_scanner and file_path.suffix.lower() in {
                '.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'
            }:
                try:
                    ji_findings = self.jinject_scanner.scan_file(file_path)
                    findings.extend(ji_findings)
                except Exception as e:
                    print(f"[!] jinject error on {file_path.name}: {e}")

            # ── Layer 1: Comprehensive scanner (secondary) ────────────────────
            if self.comprehensive_scanner and file_path.suffix in ['.py', '.js', '.jsx', '.ts', '.tsx']:
                try:
                    file_findings = self.comprehensive_scanner.scan_file(file_path)
                    findings.extend(file_findings)
                except Exception as e:
                    print(f"[!] ComprehensiveScanner error on {file_path.name}: {e}")

            # ── Layer 2: Language-specific scanners (tertiary) ────────────────
            if file_path.suffix == '.py' and self.python_scanner:
                try:
                    file_findings = self.python_scanner.scan_file(file_path)
                    findings.extend(file_findings)
                except Exception as e:
                    print(f"[!] PythonScanner error on {file_path.name}: {e}")
            elif file_path.suffix in ['.js', '.jsx', '.ts', '.tsx'] and self.js_scanner:
                try:
                    file_findings = self.js_scanner.scan_file(file_path)
                    findings.extend(file_findings)
                except Exception as e:
                    print(f"[!] JSScanner error on {file_path.name}: {e}")
            elif file_path.suffix == '.java' and self.java_scanner:
                try:
                    file_findings = self.java_scanner.scan_file(file_path)
                    findings.extend(file_findings)
                except Exception as e:
                    print(f"[!] JavaScanner error on {file_path.name}: {e}")

            # Taint analysis for Python files
            if TAINT_AVAILABLE and run_taint_analysis and file_path.suffix == '.py':
                try:
                    taint_findings = run_taint_analysis(file_path)
                    findings.extend(taint_findings)
                except Exception:
                    pass  # Taint analysis is optional, silence errors
            
            # Context-aware analysis for Python files
            if CONTEXT_AVAILABLE and run_context_analysis and file_path.suffix == '.py':
                try:
                    context_findings = run_context_analysis(file_path)
                    findings.extend(context_findings)
                except Exception:
                    pass  # Context analysis is optional
            
            # Entropy-based secret detection
            if self.entropy_scanner:
                try:
                    entropy_findings = self.entropy_scanner.scan_file(file_path)
                    findings.extend(entropy_findings)
                except Exception:
                    pass  # Entropy scanning is optional
            
            # OWASP Top 10 scanners (comprehensive coverage)
            if self.owasp_scanners:
                for category, scanner in self.owasp_scanners.items():
                    if scanner:
                        try:
                            owasp_findings = scanner.scan_file(file_path)
                            for finding in owasp_findings:
                                if 'severity_score' not in finding:
                                    finding['severity_score'] = self.severity_scorer.calculate_severity_score(finding)
                                if 'remediation' not in finding:
                                    try:
                                        finding['remediation'] = self.remediation_fetcher.get_comprehensive_remediation(finding)
                                    except:
                                        finding['remediation'] = finding.get('recommendation', '')
                            findings.extend(owasp_findings)
                        except Exception as e:
                            print(f"[!] OWASP {category} scanner error on {file_path.name}: {e}")

            # Context window extraction — ±60 lines gives the taint tracer
            # enough room to see user-input sources (e.g. request.args.get()
            # at the top of a route handler) even for large functions.
            _CONTEXT_RADIUS = 60
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as _cf:
                    file_lines = _cf.readlines()
            except Exception:
                file_lines = []

            for finding in findings:
                # Always attach a context_window to every finding
                if not finding.get('context_window'):
                    line_num = finding.get('line_number', 0)
                    if line_num and file_lines:
                        start = max(0, line_num - _CONTEXT_RADIUS - 1)
                        end   = min(len(file_lines), line_num + _CONTEXT_RADIUS)
                        finding['context_window'] = ''.join(file_lines[start:end])
                    elif finding.get('line_content'):
                        finding['context_window'] = finding['line_content']

            # ML-based scoring — uses the same context window
            if self.ml_classifier and findings:
                for finding in findings:
                    code_snippet = finding.get('context_window', '')
                    if not code_snippet.strip():
                        continue
                    try:
                        is_vuln, confidence = self.ml_classifier.predict(
                            code_snippet,
                            {
                                'file_path': str(file_path),
                                'type': finding.get('type', ''),
                            },
                        )
                        finding['ml_confidence'] = round(float(confidence), 4)
                    except Exception:
                        continue

            return findings

        # Scan files in parallel using the parallel scanner
        print(f"[*] Scanning {len(files)} files...")
        all_findings = self.parallel_scanner.scan_files_parallel(files, scan_single_file)
        self.findings.extend(all_findings)
        self._run_semgrep_scan()

        print(f"[+] SAST scan complete: {len(self.findings)} raw findings from {len(files)} files")

    def _run_semgrep_scan(self) -> None:
        if self.semgrep_scanner is None:
            return

        semgrep_findings = self.semgrep_scanner.scan_directory(self.project_path)
        self.findings.extend(semgrep_findings)
        self.scan_stats["semgrep_findings_count"] = len(semgrep_findings)
        self.scan_stats["semgrep_errors_count"] = self.semgrep_scanner.last_errors
        print(
            f"[+] Semgrep scan complete: {len(semgrep_findings)} findings "
            f"({self.semgrep_scanner.last_errors} scan errors)"
        )

    
    def _run_sca_scan(self):
        """Run SCA scanner on dependency files."""
        if not self.dependency_parser or not self.cve_matcher:
            print("[!] SCA scanner not available")
            return

        import time as _time
        SCA_PHASE_TIMEOUT = 180  # 3-minute hard ceiling for the entire SCA phase

        project_path = Path(self.project_path)
        print(f"[*] Scanning dependencies in {project_path}")

        # Directories that are never user-written source and can contain
        # thousands of nested package.json / requirements.txt files.
        _SKIP_DIRS = {
            'node_modules', '.git', '__pycache__', '.venv', 'venv',
            'dist', 'build', '.tox', '.eggs', 'site-packages',
            '.mypy_cache', '.pytest_cache',
        }

        dep_files = []
        for pattern in ['requirements.txt', 'package.json', 'pom.xml',
                         'Pipfile', 'poetry.lock', 'yarn.lock']:
            for dep_path in project_path.rglob(pattern):
                # Skip files whose path passes through an excluded directory
                if any(part in _SKIP_DIRS for part in dep_path.parts):
                    continue
                dep_files.append(dep_path)

        if not dep_files:
            print("[!] No dependency files found (excluded node_modules/build dirs)")
            return

        print(f"[*] Found {len(dep_files)} dependency files (node_modules excluded)")

        total_vulns = 0
        sca_start = _time.time()

        for idx, dep_path in enumerate(dep_files, 1):
            elapsed = _time.time() - sca_start
            if elapsed >= SCA_PHASE_TIMEOUT:
                print(f"[!] SCA phase time limit ({SCA_PHASE_TIMEOUT}s) reached after "
                      f"{idx - 1}/{len(dep_files)} files – moving to next phase")
                break

            try:
                print(f"[*] Parsing {dep_path.name}...")
                dependencies = self.dependency_parser.parse(dep_path)
                print(f"[*] Found {len(dependencies)} dependencies in {dep_path.name}")

                if dependencies:
                    vulnerabilities = self.cve_matcher.match(dependencies)
                    print(f"[+] Found {len(vulnerabilities)} vulnerabilities in {dep_path.name}")

                    for vuln in vulnerabilities:
                        severity_score = self.severity_scorer.calculate_severity_score({
                            'severity': vuln.get('severity', 'MEDIUM'),
                            'owasp_category': 'A06',
                            'confidence': 'high'
                        })

                        finding = {
                            'rule_id': f'SCA-{vuln.get("cve_id", "UNKNOWN")}-{hash(str(dep_path)) % 100000}',
                            'line_number': 0,
                            'line_content': f"{vuln['package']}=={vuln.get('version', 'unknown')}",
                            'match': vuln['package'],
                            'file_path': str(dep_path),
                            'severity': vuln.get('severity', 'MEDIUM'),
                            'severity_score': severity_score,
                            'owasp_category': 'A06',
                            'owasp_category_full': 'A06:2021 - Vulnerable and Outdated Components',
                            'description': (
                                f"Vulnerable dependency: {vuln['package']} "
                                f"{vuln.get('version', 'unknown')} - "
                                f"{vuln.get('cve_id', 'UNKNOWN')}. "
                                f"{vuln.get('description', '')}"
                            ),
                            'recommendation': f"Update {vuln['package']} to version {vuln.get('fixed_version', 'latest')}",
                            'cve_id': vuln.get('cve_id', 'UNKNOWN'),
                            'package': vuln['package'],
                            'version': vuln.get('version', 'unknown'),
                            'confidence': 'high',
                            'exploitability': 'high',
                            'scan_type': 'SCA'
                        }

                        # Add remediation
                        try:
                            remediation = self.remediation_fetcher.get_comprehensive_remediation(finding)
                            finding['remediation'] = remediation
                        except Exception:
                            finding['remediation'] = f"Update {vuln['package']} to a secure version"

                        self.findings.append(finding)
                        total_vulns += 1

            except Exception as e:
                print(f"[!] Error scanning {dep_path}: {e}")

        print(f"[+] SCA scan complete: {total_vulns} dependency vulnerabilities found "
              f"in {_time.time() - sca_start:.1f}s")
    
    def _run_config_scan(self):
        """Run configuration and secrets scanning."""
        if not self.secrets_scanner or not self.env_scanner:
            return
        
        files = list(self.file_loader.get_files())
        print(f"[*] Scanning {len(files)} files for secrets and misconfigurations...")
        
        secrets_count = 0
        config_count = 0
        
        for file_path in files:
            # Secrets scanning (scan all files, not just config files)
            try:
                secrets_findings = self.secrets_scanner.scan_file(file_path)
                if secrets_findings:
                    self.findings.extend(secrets_findings)
                    secrets_count += len(secrets_findings)
            except Exception as e:
                pass
            
            # Environment file scanning
            if '.env' in file_path.name.lower() or 'config' in file_path.name.lower() or 'settings' in file_path.name.lower():
                try:
                    env_findings = self.env_scanner.scan_file(file_path)
                    if env_findings:
                        self.findings.extend(env_findings)
                        config_count += len(env_findings)
                except Exception as e:
                    pass
        
        print(f"[+] Config scan complete: {secrets_count} secrets, {config_count} misconfigurations")
    
    def _post_process_findings(self):
        """Post-process findings: map to OWASP, assess risk, deduplicate, group."""
        # Ensure all findings have OWASP category
        for finding in self.findings:
            if 'owasp_category' not in finding or not finding.get('owasp_category') or finding.get('owasp_category') == 'UNKNOWN':
                finding_type = finding.get('type', '').lower()
                if 'sql' in finding_type or 'injection' in finding_type or 'command' in finding_type or 'nosql' in finding_type:
                    finding['owasp_category'] = 'A03'
                elif 'xss' in finding_type:
                    finding['owasp_category'] = 'A03'
                elif 'access' in finding_type or 'authorization' in finding_type or 'idor' in finding_type or 'csrf' in finding_type:
                    finding['owasp_category'] = 'A01'
                elif 'crypto' in finding_type or 'hash' in finding_type or 'encryption' in finding_type or 'weak' in finding_type:
                    finding['owasp_category'] = 'A02'
                elif 'secret' in finding_type or 'password' in finding_type or 'hardcoded' in finding_type:
                    finding['owasp_category'] = 'A02'
                elif 'auth' in finding_type or 'login' in finding_type or 'session' in finding_type:
                    finding['owasp_category'] = 'A07'
                elif 'ssrf' in finding_type:
                    finding['owasp_category'] = 'A10'
                elif 'deserialization' in finding_type or 'pickle' in finding_type or 'yaml' in finding_type:
                    finding['owasp_category'] = 'A08'
                elif 'logging' in finding_type or 'log' in finding_type:
                    finding['owasp_category'] = 'A09'
                elif 'config' in finding_type or 'misconfiguration' in finding_type or 'cors' in finding_type:
                    finding['owasp_category'] = 'A05'
                elif 'design' in finding_type or 'validation' in finding_type or 'default' in finding_type:
                    finding['owasp_category'] = 'A04'
                elif 'dependency' in finding_type or 'cve' in finding_type or 'vulnerable' in finding_type or 'sca' in finding_type.lower():
                    finding['owasp_category'] = 'A06'
                else:
                    finding['owasp_category'] = 'A04'
        
        # Map to OWASP categories
        self.findings = [self.owasp_mapper.map_finding(f) for f in self.findings]
        
        # Ensure severity scores and lightweight remediation
        for finding in self.findings:
            if 'severity_score' not in finding:
                finding['severity_score'] = self.severity_scorer.calculate_severity_score(finding)
            if 'remediation' not in finding:
                finding['remediation'] = finding.get(
                    'recommendation',
                    'Review and fix the vulnerability according to best practices for this issue type.',
                )
        
        # Assess risk
        self.findings = self.risk_engine.assess_findings(self.findings)

        # ═══════════════════════════════════════════════════════════════
        # EXPOSURE-TIER RISK MULTIPLIER
        # A SQLi in a public HTTP handler is far more dangerous than the
        # same pattern in an internal background job or CLI script.
        # Multipliers adjust severity_score without changing severity label.
        # ═══════════════════════════════════════════════════════════════
        _TIER_PATTERNS = {
            "INTERNET": [
                "/api/", "/views/", "/routes/", "/controllers/", "/handlers/",
                "app.py", "server.py", "main.py", "wsgi.py", "asgi.py",
                "urls.py", "router.py", "endpoint", "webhook",
            ],
            "INTERNAL": [
                "/admin/", "/internal/", "/jobs/", "/tasks/", "/workers/",
                "/cron/", "/batch/", "/management/",
            ],
            "CLI": [
                "/cli/", "/scripts/", "/bin/", "__main__", "/tools/",
                "/migrations/", "/fixtures/",
            ],
        }
        _TIER_MULT = {"INTERNET": 1.3, "INTERNAL": 0.9, "CLI": 0.7, "UNKNOWN": 1.0}

        def _detect_tier(fp: str) -> str:
            fpl = fp.lower()
            for tier, patterns in _TIER_PATTERNS.items():
                if any(p in fpl for p in patterns):
                    return tier
            return "UNKNOWN"

        for finding in self.findings:
            tier = _detect_tier(finding.get("file_path", ""))
            finding["exposure_tier"] = tier
            raw = finding.get("severity_score", 50)
            finding["severity_score"] = max(1, min(100, int(raw * _TIER_MULT[tier])))

        # ═══════════════════════════════════════════════════════════════
        # STAGE 1: Aggressive Deduplication
        # Key = (file_path, line_number, normalized_vuln_type)
        # This prevents the SAME line being reported multiple times by
        # different scanners or overlapping regex patterns.
        # ═══════════════════════════════════════════════════════════════
        seen: dict = {}
        for finding in self.findings:
            vuln_type = self._normalize_vuln_type(finding)
            key = (
                finding.get('file_path', ''),
                finding.get('line_number', 0),
                vuln_type,
            )
            if key not in seen:
                seen[key] = finding
            else:
                # Keep whichever has a higher severity_score
                if finding.get('severity_score', 0) > seen[key].get('severity_score', 0):
                    seen[key] = finding
        self.findings = list(seen.values())

        # ═══════════════════════════════════════════════════════════════
        # STAGE 2: Smart Vulnerability Grouping
        # Groups related findings so the UI can display them together:
        #   - Same secret type + same matched value → one group
        #   - Same policy violation across files → one group
        #   - Same CVE across dependency files → one group
        #   - Same code pattern in same file → one group
        # Each finding gets: group_id, group_key, group_count
        # ═══════════════════════════════════════════════════════════════
        self._assign_groups()

        # Sort by severity score (highest first)
        self.findings.sort(key=lambda x: x.get('severity_score', 0), reverse=True)

        print(f"[+] Post-processing complete: {len(self.findings)} unique findings "
              f"in {len(set(f.get('group_id', '') for f in self.findings))} groups")

    @staticmethod
    def _normalize_vuln_type(finding: dict) -> str:
        """Normalize vulnerability type for deduplication.
        
        Maps all related types to a single canonical name so that e.g.
        'hardcoded_password', 'hardcoded_secret', 'hardcoded_api_key' from
        different scanners don't produce separate findings for the same line.
        """
        vuln_type = (finding.get('type') or finding.get('vuln_type') or
                     finding.get('secret_type') or '').lower().strip()
        
        # Hardcoded credentials — all map to one type
        if any(k in vuln_type for k in ['hardcoded', 'secret', 'credential', 'api_key', 'token', 'aws_key', 'private_key']):
            return 'hardcoded_credential'
        
        # SQL injection variants
        if any(k in vuln_type for k in ['sql_injection', 'sqli', 'nosql']):
            return 'sql_injection'
        
        # Command injection variants
        if any(k in vuln_type for k in ['command_injection', 'cmdi', 'os_command', 'code_injection', 'unsafe_eval']):
            return 'code_injection'
        
        # XSS variants
        if any(k in vuln_type for k in ['xss', 'cross_site_scripting', 'cross-site']):
            return 'xss'
        
        # Weak crypto variants
        if any(k in vuln_type for k in ['weak_hash', 'weak_crypto', 'weak_encryption', 'md5', 'sha1']):
            return 'weak_crypto'
        
        # Deserialization variants
        if any(k in vuln_type for k in ['deserialization', 'pickle', 'unsafe_deser']):
            return 'unsafe_deserialization'
        
        # Path traversal variants
        if any(k in vuln_type for k in ['path_traversal', 'directory_traversal', 'lfi']):
            return 'path_traversal'
        
        # Misc / debug
        if any(k in vuln_type for k in ['debug', 'debug_enabled', 'debug_mode']):
            return 'debug_enabled'
        
        # Information disclosure
        if any(k in vuln_type for k in ['info_disclosure', 'information_disclosure', 'info_leak', 'stack_trace']):
            return 'info_disclosure'
        
        return vuln_type or 'unknown'

    def _assign_groups(self):
        """Assign group_id to each finding based on smart clustering.
        
        Grouping strategy (in priority order):
          1. Same CVE ID → same group (SCA findings)
          2. Same line content + same vuln type → same group (duplicate code)
          3. Same secret type + similar match value → same group (secrets)
          4. Same policy/vuln_type across files → same group (policy violations)
          5. Everything else → unique group per finding
        """
        import hashlib
        
        groups: Dict[str, List[Dict]] = {}
        
        for finding in self.findings:
            group_key = self._compute_group_key(finding)
            finding['group_key'] = group_key
            
            if group_key not in groups:
                # Create a deterministic group_id from the key
                group_id = hashlib.md5(group_key.encode()).hexdigest()[:12]
                groups[group_key] = {'id': group_id, 'members': []}
            
            groups[group_key]['members'].append(finding)
        
        # Assign group_id and group_count to each finding
        for group_key, group_info in groups.items():
            group_id = group_info['id']
            count = len(group_info['members'])
            for finding in group_info['members']:
                finding['group_id'] = group_id
                finding['group_count'] = count

    @staticmethod
    def _compute_group_key(finding: dict) -> str:
        """Compute a clustering key for a finding.
        
        Findings with the same group key are considered related/duplicate
        and will be displayed together in the UI.
        """
        vuln_type = (finding.get('type') or finding.get('vuln_type') or '').lower()
        scan_type = (finding.get('scan_type') or '').lower()
        
        # ── Strategy 1: SCA — group by CVE ID ──
        cve_id = finding.get('cve_id', '')
        if cve_id and cve_id != 'UNKNOWN':
            return f"cve:{cve_id}"
        
        # ── Strategy 2: Secrets — group by secret type + truncated value ──
        secret_type = finding.get('secret_type', '')
        if secret_type or any(k in vuln_type for k in ['hardcoded', 'secret', 'credential', 'api_key', 'token']):
            # Group same secret types together (e.g., all hardcoded passwords)
            match_val = (finding.get('match') or '')[:15]  # Truncate for privacy
            stype = secret_type or 'secret'
            return f"secret:{stype}:{match_val}"
        
        # ── Strategy 3: Policy violations — group same policy across files ──
        policy_types = ['debug_enabled', 'debug_mode', 'cors_wildcard', 'wildcard_hosts',
                        'ssl_verification_disabled', 'silent_exception', 'weak_permissions',
                        'plaintext_password', 'missing_auth']
        if vuln_type in policy_types:
            return f"policy:{vuln_type}"
        
        # ── Strategy 4: Same code pattern — group by line content hash ──
        line_content = (finding.get('line_content') or '').strip()
        if line_content:
            # Same exact line of code with same vuln type = same group
            import hashlib
            content_hash = hashlib.md5(line_content.encode()).hexdigest()[:8]
            return f"code:{vuln_type}:{content_hash}"
        
        # ── Strategy 5: Fallback — unique per finding ──
        file_path = finding.get('file_path', '')
        line_num = finding.get('line_number', 0)
        return f"unique:{file_path}:{line_num}:{vuln_type}"

    def _run_ai_verification(self):
        """Run Ollama AI verification on ALL findings from all phases.
        
        This runs AFTER all scanning phases (SAST, SCA, Config, CI/CD, IaC)
        so every finding gets AI analysis — not just SAST findings.
        """
        if not self.findings:
            print("[*] No findings to verify")
            return
        
        try:
            from core.ollama_verifier import _ensure_ollama_running, verify_findings_with_ollama
            if _ensure_ollama_running():
                print(f"[*] Running Ollama AI verification on {len(self.findings)} findings...")
                self.findings = verify_findings_with_ollama(self.findings)
                print("[+] Ollama verification complete")
            else:
                print("[!] Ollama not available — skipping AI verification. Start with: ollama serve")
        except Exception as _ollama_exc:
            print(f"[!] Ollama verification skipped: {_ollama_exc}")

    def _run_cicd_scan(self):
        """Run CI/CD pipeline scanner on configuration files."""
        if not self.cicd_scanner:
            print("[!] CI/CD scanner not available")
            return
        try:
            cicd_findings = self.cicd_scanner.scan_directory(self.project_path)
            if cicd_findings:
                self.findings.extend(cicd_findings)
                print(f"[+] CI/CD scan: {len(cicd_findings)} pipeline security issues found")
            else:
                print("[+] CI/CD scan: No pipeline issues found")
        except Exception as exc:
            print(f"[!] CI/CD scan error: {exc}")

    def _run_iac_scan(self):
        """Run Infrastructure-as-Code scanner."""
        if not self.iac_scanner:
            print("[!] IaC scanner not available")
            return
        try:
            iac_findings = self.iac_scanner.scan_directory(self.project_path)
            if iac_findings:
                self.findings.extend(iac_findings)
                print(f"[+] IaC scan: {len(iac_findings)} infrastructure issues found")
            else:
                print("[+] IaC scan: No infrastructure issues found")
        except Exception as exc:
            print(f"[!] IaC scan error: {exc}")

    def _run_gnn_scan(self):
        """Phase 7: GNN structural taint analysis.

        Runs only when OWASPGUARD_GNN_ENABLED=true.
        Low-confidence GNN assessments suppress code findings on the same file
        and taint path with a matching CWE or vulnerability type.
        GNN findings are then merged with deduplication.
        """
        self.gnn_findings = []
        self.gnn_filtered_findings = []
        if not self._gnn_enabled or scan_directory_gnn is None:
            print("[!] GNN scanner disabled — set OWASPGUARD_GNN_ENABLED=true to enable")
            return

        try:
            gnn_findings, meta = scan_directory_gnn(
                self.project_path,
                langs=self.languages,
            )
        except Exception as exc:
            print(f"[!] GNN scan error: {exc}")
            if self.components is not None:
                raise RuntimeError("GNN component scan failed") from exc
            return

        self.gnn_findings = gnn_findings
        filter_candidates = meta.pop("gnn_filter_candidates", [])
        self.gnn_filtered_findings = self._filter_low_confidence_code_findings(
            filter_candidates
        )
        meta["gnn_filter_candidates_count"] = len(filter_candidates)
        meta["gnn_code_findings_suppressed"] = len(self.gnn_filtered_findings)
        meta["gnn_semgrep_findings_suppressed"] = sum(
            finding.get("scan_type") == "SEMGREP"
            for finding in self.gnn_filtered_findings
        )
        self.scan_stats["gnn_meta"] = meta
        if not gnn_findings:
            meta["gnn_findings_added"] = 0
            meta["gnn_findings_deduplicated"] = 0
            print(f"[+] GNN scan: No findings "
                  f"({meta.get('gnn_files_scanned', 0)} files scanned, "
                  f"{meta.get('gnn_files_skipped', 0)} skipped); "
                  f"suppressed {len(self.gnn_filtered_findings)} low-confidence code findings "
                  f"({meta['gnn_semgrep_findings_suppressed']} Semgrep)")
            return

        # ── Dedup: skip GNN finding if SAST already found same (file, line, type) ──
        existing_keys: set[tuple] = set()
        for f in self.findings:
            vt = self._normalize_vuln_type(f)
            existing_keys.add((
                f.get("file_path", ""),
                int(f.get("line_number", 0)),
                vt,
            ))

        new_count = 0
        for gf in gnn_findings:
            vt = self._normalize_vuln_type(gf)
            key = (gf.get("file_path", ""), int(gf.get("line_number", 0)), vt)
            if key in existing_keys:
                continue  # SAST already caught this — skip duplicate
            self.findings.append(gf)
            existing_keys.add(key)
            new_count += 1

        meta["gnn_findings_added"] = new_count
        meta["gnn_findings_deduplicated"] = len(gnn_findings) - new_count
        print(
            f"[+] GNN scan: {new_count} new findings added "
            f"({len(gnn_findings) - new_count} duplicates suppressed) | "
            f"files={meta.get('gnn_files_scanned', 0)} "
            f"skipped={meta.get('gnn_files_skipped', 0)} "
            f"suppressed_by_threshold={meta.get('gnn_findings_suppressed', 0)} "
            f"code_findings_suppressed={len(self.gnn_filtered_findings)} "
            f"semgrep_suppressed={meta['gnn_semgrep_findings_suppressed']} "
            f"avg_taint={meta.get('gnn_avg_taint_score', 0.0):.3f}"
        )

    @staticmethod
    def _normalize_cwe_id(value: object) -> str:
        match = re.search(r"CWE-\d+", str(value), re.IGNORECASE)
        return match.group(0).upper() if match else ""

    def _finding_path_key(self, value: object) -> str:
        finding_path = Path(str(value))
        if not finding_path.is_absolute():
            finding_path = Path(self.project_path) / finding_path
        return str(finding_path.resolve())

    def _filter_low_confidence_code_findings(
        self,
        candidates: List[Dict],
    ) -> List[Dict]:
        assessed_sinks: Dict[tuple[str, int], List[Dict]] = {}
        for candidate in candidates:
            path = candidate.get("file_path")
            cwe = self._normalize_cwe_id(candidate.get("cwe", ""))
            try:
                line_number = int(candidate.get("line_number", 0))
            except (TypeError, ValueError):
                continue
            if not path or not cwe or line_number < 1:
                continue
            assessed_lines = {line_number}
            path_lines = candidate.get("path_lines", [])
            if isinstance(path_lines, list):
                for path_line in path_lines:
                    try:
                        parsed_line = int(path_line)
                    except (TypeError, ValueError):
                        continue
                    if parsed_line > 0:
                        assessed_lines.add(parsed_line)
            path_key = self._finding_path_key(path)
            for assessed_line in assessed_lines:
                key = (path_key, assessed_line)
                assessed_sinks.setdefault(key, []).append(candidate)

        retained_findings: List[Dict] = []
        suppressed_findings: List[Dict] = []
        for finding in self.findings:
            scan_type = str(finding.get("scan_type", "")).upper()
            if scan_type not in GNN_FILTERABLE_SCAN_TYPES:
                retained_findings.append(finding)
                continue

            cwe = self._normalize_cwe_id(finding.get("cwe", finding.get("cwe_id", "")))
            try:
                line_number = int(finding.get("line_number", 0))
            except (TypeError, ValueError):
                line_number = 0
            key = (self._finding_path_key(finding.get("file_path", "")), line_number)
            finding_type = self._normalize_vuln_type(finding)
            candidate = next(
                (
                    assessed
                    for assessed in assessed_sinks.get(key, [])
                    if cwe == self._normalize_cwe_id(assessed.get("cwe", ""))
                    or (
                        finding_type != "unknown"
                        and finding_type == self._normalize_vuln_type(assessed)
                    )
                ),
                None,
            )
            if candidate is None:
                retained_findings.append(finding)
                continue

            candidate_cwe = self._normalize_cwe_id(candidate.get("cwe", ""))
            match_basis = "cwe" if cwe == candidate_cwe else "vulnerability_type"
            suppressed_findings.append({
                "rule_id": finding.get("rule_id", ""),
                "scan_type": scan_type,
                "file_path": finding.get("file_path", ""),
                "line_number": line_number,
                "cwe": cwe,
                "severity": finding.get("severity", "UNKNOWN"),
                "gnn_filter_status": "suppressed_low_confidence",
                "gnn_filter_match_basis": match_basis,
                "gnn_filter_cwe": candidate_cwe,
                "gnn_filter_vuln_type": self._normalize_vuln_type(candidate),
                "gnn_filter_sink_line": int(candidate.get("line_number", 0)),
                "gnn_filter_confidence": candidate.get("confidence"),
                "gnn_filter_threshold": candidate.get("threshold"),
            })

        self.findings = retained_findings
        return suppressed_findings

    def _run_cross_file_taint_scan(self):
        """Phase 0: Run project-wide cross-file taint analysis."""
        if not CROSS_FILE_TAINT_AVAILABLE or run_cross_file_taint is None:
            print("[!] Cross-file taint engine not available")
            return
        try:
            xfile_findings = run_cross_file_taint(self.project_path, max_files=150)
            if xfile_findings:
                self.findings.extend(xfile_findings)
                print(f"[+] Cross-file taint: {len(xfile_findings)} cross-module data-flow issues found")
            else:
                print("[+] Cross-file taint: No cross-module vulnerabilities found")
        except Exception as exc:
            print(f"[!] Cross-file taint scan error: {exc}")
