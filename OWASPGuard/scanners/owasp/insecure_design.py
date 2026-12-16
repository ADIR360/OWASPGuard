"""
OWASP A04: Insecure Design Scanner
"""
import re
from pathlib import Path
from typing import List, Dict

class InsecureDesignScanner:
    """
    Detect insecure design patterns (OWASP A04:2021)
    
    Patterns:
    - Missing security controls
    - Insecure default configurations
    - Missing input validation
    - Insecure error handling
    """
    
    def scan_file(self, file_path: Path) -> List[Dict]:
        """Scan for insecure design issues"""
        findings = []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except:
            return []
        
        findings.extend(self._check_missing_validation(content, file_path))
        findings.extend(self._check_insecure_defaults(content, file_path))
        findings.extend(self._check_missing_security_headers(content, file_path))
        findings.extend(self._check_insecure_error_handling(content, file_path))
        
        return findings
    
    def _check_missing_validation(self, content: str, file_path: Path) -> List[Dict]:
        """Check for user input flowing directly into dangerous sinks without validation.

        NOTE: We deliberately do NOT flag every request.GET[] access — that
        would produce thousands of FPs (every web endpoint reads request data).
        Instead we only flag when user input flows DIRECTLY into a dangerous
        sink (SQL, file, OS command, eval) without any intermediate call.
        """
        findings = []

        # Dangerous sinks that should never receive raw user input
        sink_patterns = [
            # SQL with user input concat
            r'\.execute\s*\([^)]*request\.(?:GET|POST|args|form|json)',
            r'\.execute\s*\([^)]*\+\s*request\.',
            # OS command with user input
            r'os\.system\s*\([^)]*request\.',
            r'subprocess\.[a-z]+\s*\([^)]*request\.',
            # File access with user input path (no sanitization)
            r'open\s*\([^)]*request\.(?:GET|POST|args|form)',
        ]

        lines = content.split('\n')

        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern in sink_patterns:
                if re.search(pattern, line):
                    # Check for validation in surrounding context
                    context = '\n'.join(lines[max(0, i-5):min(i+5, len(lines))])
                    has_validation = any(val in context for val in [
                        'validate', 'sanitize', 'check', 'verify', 'is_valid',
                        'escape', 'quote', 'encode', 'filter',
                    ])
                    if not has_validation:
                        findings.append({
                            'rule_id': f'A04-VALID-{i}-{abs(hash(line)) % 10000}',
                            'type': 'missing_validation',
                            'severity': 'MEDIUM',
                            'line_number': i + 1,
                            'line_content': stripped,
                            'file_path': str(file_path),
                            'owasp_category': 'A04',
                            'owasp_category_full': 'A04:2021 - Insecure Design',
                            'description': 'User input flows directly into a dangerous sink without validation',
                            'confidence': 0.75,
                            'recommendation': 'Validate and sanitize input before using in SQL/OS/file operations',
                            'scan_type': 'SAST'
                        })
                    break  # one finding per line

        return findings
    
    def _check_insecure_defaults(self, content: str, file_path: Path) -> List[Dict]:
        """Check for insecure default configurations"""
        findings = []
        
        # Pattern: Insecure defaults
        insecure_defaults = [
            r'DEBUG\s*=\s*True',
            r'debug\s*=\s*True',
            r'SECRET_KEY\s*=\s*["\']dev["\']',
            r'ALLOWED_HOSTS\s*=\s*\[\s*["\']\*["\']',
        ]
        
        lines = content.split('\n')
        
        for i, line in enumerate(lines):
            for pattern in insecure_defaults:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        'rule_id': f'A04-DEFAULT-{i}-{hash(line) % 10000}',
                        'type': 'insecure_default',
                        'severity': 'HIGH',
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'file_path': str(file_path),
                        'owasp_category': 'A04',
                        'owasp_category_full': 'A04:2021 - Insecure Design',
                        'description': 'Insecure default configuration detected',
                        'confidence': 0.9,
                        'recommendation': 'Use secure defaults for production',
                        'scan_type': 'SAST'
                    })
        
        return findings
    
    def _check_missing_security_headers(self, content: str, file_path: Path) -> List[Dict]:
        """Security headers check — disabled.

        Security headers (CSP, X-Frame-Options, HSTS) are almost always set
        globally in middleware or WSGI/ASGI configuration, NOT in individual
        view functions. Checking within 10 lines of each Response() call
        produces near-100% false positives for any framework (Django, Flask,
        FastAPI) that uses middleware for header injection.

        Instead, check for explicit security header presence in config files.
        """
        return []
    
    def _check_insecure_error_handling(self, content: str, file_path: Path) -> List[Dict]:
        """Check for insecure error handling that exposes sensitive information."""
        findings = []

        # Only flag genuine stack-trace / traceback exposure patterns.
        # The previous patterns (raise Error(request.), return error request.)
        # fired on perfectly normal error handling code.
        patterns = [
            r'traceback\.print_exc\s*\(',
            r'traceback\.format_exc\s*\(.*(?:response|return|print|log\.info)',
            r'print\s*\([^)]*traceback',
        ]

        lines = content.split('\n')

        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//'):
                continue
            for pattern in patterns:
                if re.search(pattern, line):
                    findings.append({
                        'rule_id': f'A04-ERROR-{i}-{abs(hash(line)) % 10000}',
                        'type': 'insecure_error_handling',
                        'severity': 'MEDIUM',
                        'line_number': i + 1,
                        'line_content': stripped,
                        'file_path': str(file_path),
                        'owasp_category': 'A04',
                        'owasp_category_full': 'A04:2021 - Insecure Design',
                        'description': 'Stack trace may be exposed to end users',
                        'confidence': 0.75,
                        'recommendation': 'Log tracebacks server-side; return generic error messages to clients',
                        'scan_type': 'SAST'
                    })
                    break

        return findings

