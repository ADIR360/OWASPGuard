"""
OWASP A09: Security Logging and Monitoring Failures Scanner

FALSE POSITIVE REDUCTION:
  - Skips frontend files (JSX, TSX, HTML, CSS) — no server-side logging needed
  - Skips lock files, config files, READMEs
  - Limits findings to 3 per file maximum per category
  - Requires actual security-relevant context (not just any function call)
  - The old scanner flagged ANY function with 'login', 'delete', 'update' in its name —
    even React component handlers like `onClick={handleLogin}`. This version only flags
    server-side code with actual authentication/authorization logic.
"""
import re
from pathlib import Path
from typing import List, Dict


class LoggingFailuresScanner:
    """
    Detect logging and monitoring failures (OWASP A09:2021)
    """

    # Files that should NEVER be scanned for logging issues
    _SKIP_EXTENSIONS = {
        '.jsx', '.tsx', '.css', '.scss', '.html', '.svg', '.md',
        '.json', '.lock', '.yaml', '.yml', '.toml', '.ini', '.conf',
        '.map', '.min.js',
    }

    _SKIP_FILENAMES = {
        'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
        'tsconfig.json', 'babel.config.js', 'webpack.config.js',
        'README.md', 'CHANGELOG.md', '.gitignore', '.env.example',
    }

    # Maximum findings per file per category
    _MAX_PER_CATEGORY = 3

    def scan_file(self, file_path: Path) -> List[Dict]:
        """Scan for logging failures"""
        findings = []

        # Skip non-backend files entirely
        ext = file_path.suffix.lower()
        name = file_path.name.lower()
        if ext in self._SKIP_EXTENSIONS or name in self._SKIP_FILENAMES:
            return []

        # Skip test/example directories
        path_str = str(file_path).lower()
        if any(d in path_str for d in ['/test/', '/tests/', '/examples/', '/__tests__/', '/node_modules/']):
            return []

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except:
            return []

        # Only scan files that actually contain security-relevant code
        security_indicators = [
            'authenticate', 'authorize', 'permission', 'login',
            'session', 'token', 'password', 'credential',
            'bcrypt', 'jwt', 'oauth', 'rbac',
            '@login_required', '@authenticate', '@require_auth',
        ]
        has_security_code = any(ind in content.lower() for ind in security_indicators)
        if not has_security_code:
            return []

        findings.extend(self._check_missing_security_logging(content, file_path))
        findings.extend(self._check_logging_sensitive_data(content, file_path))
        findings.extend(self._check_insufficient_logging(content, file_path))

        return findings

    def _check_missing_security_logging(self, content: str, file_path: Path) -> List[Dict]:
        """Check for missing security event logging — only in actual backend code."""
        findings = []

        # Only flag real security operations, NOT frontend handlers
        security_events = [
            r'def\s+(?:authenticate|login|verify_password)\s*\(',  # Python auth
            r'def\s+(?:authorize|check_permission|require_role)\s*\(',
            r'app\.(post|put|delete)\s*\(["\'][^"\']*(?:auth|login|session)["\']',  # Flask/Express routes
            r'router\.(post|put|delete)\s*\(["\'][^"\']*(?:auth|login|session)["\']',
        ]

        lines = content.split('\n')
        count = 0

        for i, line in enumerate(lines):
            if count >= self._MAX_PER_CATEGORY:
                break
            for pattern in security_events:
                if re.search(pattern, line, re.IGNORECASE):
                    context = '\n'.join(lines[max(0, i-5):min(i+10, len(lines))])
                    has_logging = any(log in context for log in [
                        'log', 'logger', 'logging', 'audit', 'console.log'
                    ])

                    if not has_logging:
                        findings.append({
                            'rule_id': f'A09-LOG-{i}-{hash(line) % 10000}',
                            'type': 'missing_security_logging',
                            'severity': 'MEDIUM',
                            'line_number': i + 1,
                            'line_content': line.strip(),
                            'file_path': str(file_path),
                            'owasp_category': 'A09',
                            'owasp_category_full': 'A09:2021 - Security Logging and Monitoring Failures',
                            'description': 'Security event without logging',
                            'confidence': 0.7,
                            'recommendation': 'Log all security-relevant events (login, auth failures, etc.)',
                            'scan_type': 'SAST'
                        })
                        count += 1

        return findings

    def _check_logging_sensitive_data(self, content: str, file_path: Path) -> List[Dict]:
        """Check for logging sensitive data"""
        findings = []

        # Pattern: Logging passwords, tokens, etc.
        sensitive_patterns = [
            r'log\s*\([^)]*password',
            r'logger\.\w+\([^)]*password',
            r'print\s*\([^)]*token',
            r'log\s*\([^)]*secret',
        ]

        lines = content.split('\n')
        count = 0

        for i, line in enumerate(lines):
            if count >= self._MAX_PER_CATEGORY:
                break
            # Skip comments
            stripped = line.strip()
            if stripped.startswith('#') or stripped.startswith('//') or stripped.startswith('/*'):
                continue

            for pattern in sensitive_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        'rule_id': f'A09-SENSITIVE-{i}-{hash(line) % 10000}',
                        'type': 'logging_sensitive_data',
                        'severity': 'HIGH',
                        'line_number': i + 1,
                        'line_content': line.strip()[:100],
                        'file_path': str(file_path),
                        'owasp_category': 'A09',
                        'owasp_category_full': 'A09:2021 - Security Logging and Monitoring Failures',
                        'description': 'Sensitive data being logged',
                        'confidence': 0.9,
                        'recommendation': 'Never log passwords, tokens, or other sensitive data',
                        'scan_type': 'SAST'
                    })
                    count += 1
                    break  # one per line

        return findings

    def _check_insufficient_logging(self, content: str, file_path: Path) -> List[Dict]:
        """Check for insufficient logging detail — capped to avoid noise."""
        findings = []

        # Only flag in Python/JS backend files with actual error handling
        if 'except' not in content and 'catch' not in content:
            return []

        lines = content.split('\n')
        count = 0

        for i, line in enumerate(lines):
            if count >= self._MAX_PER_CATEGORY:
                break

            stripped = line.strip()
            # Python: except blocks
            is_except = stripped.startswith('except') and ':' in stripped
            # JavaScript: catch blocks
            is_catch = 'catch' in stripped and '(' in stripped and ')' in stripped

            if is_except or is_catch:
                # Check if error is logged with context
                context = '\n'.join(lines[i:min(i+5, len(lines))])
                has_detailed_logging = any(detail in context for detail in [
                    'logger.error', 'logger.exception', 'log.error',
                    'log.exception', 'traceback', 'stack', 'console.error',
                    'logging.error', 'logging.exception',
                ])

                # Also skip if it reraises
                if 'raise' in context or 'throw' in context:
                    continue

                # Skip bare except with pass (that's a different finding type)
                if 'pass' in context and is_except:
                    continue

                if not has_detailed_logging:
                    findings.append({
                        'rule_id': f'A09-INSUFFICIENT-{i}-{hash(line) % 10000}',
                        'type': 'insufficient_logging',
                        'severity': 'LOW',
                        'line_number': i + 1,
                        'line_content': stripped,
                        'file_path': str(file_path),
                        'owasp_category': 'A09',
                        'owasp_category_full': 'A09:2021 - Security Logging and Monitoring Failures',
                        'description': 'Insufficient error logging - missing context',
                        'confidence': 0.6,
                        'recommendation': 'Log errors with full context (stack trace, user, timestamp)',
                        'scan_type': 'SAST'
                    })
                    count += 1

        return findings
