"""
Secrets scanner - detects hardcoded API keys, tokens, passwords.
Maps to A02 (Cryptographic Failures) and A08 (Data Integrity).

FALSE POSITIVE REDUCTION:
  - Skips environment variable lookups (os.environ, os.getenv, config[...])
  - Skips test/example/sample files and directories  
  - Skips placeholder values (changeme, default, test, etc.)
  - Checks Shannon entropy — low-entropy "secrets" are usually not real
  - Skips function parameter defaults and comparison lines
"""
import math
import re
from pathlib import Path
from typing import List, Dict
from core.rule_engine import RuleEngine
from core.file_loader import FileLoader
from core.severity_scorer import SeverityScorer
from core.remediation_fetcher import RemediationFetcher


class SecretsScanner:
    """Scans for hardcoded secrets and credentials with smart FP filtering."""
    
    # Common secret patterns
    SECRET_PATTERNS = {
        'api_key': [
            r'api[_-]?key\s*[=:]\s*["\']([^"\']+)["\']',
            r'apikey\s*[=:]\s*["\']([^"\']+)["\']',
        ],
        'aws_key': [
            r'aws[_-]?access[_-]?key[_-]?id\s*[=:]\s*["\']([^"\']+)["\']',
            r'AKIA[0-9A-Z]{16}',
        ],
        'password': [
            r'password\s*[=:]\s*["\']([^"\']+)["\']',
            r'pwd\s*[=:]\s*["\']([^"\']+)["\']',
        ],
        'token': [
            r'token\s*[=:]\s*["\']([^"\']+)["\']',
            r'secret[_-]?token\s*[=:]\s*["\']([^"\']+)["\']',
        ],
        'private_key': [
            r'-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----',
        ]
    }

    # Values that are ALWAYS false positives
    PLACEHOLDER_VALUES = frozenset({
        'changeme', 'change_me', 'change-me', 'replace_me', 'replace-me',
        'your_password', 'your_key', 'your_token', 'your_secret',
        'test', 'testing', 'test123', 'testpass', 'testpassword',
        'password', 'password123', 'pass', 'pass123', 'passwd',
        'admin', 'admin123', 'administrator', 'root',
        'default', 'default_password', 'default_key',
        'dummy', 'dummy_key', 'dummy_password',
        'fake', 'fake_key', 'fake_password', 'mock',
        'sample', 'sample_key', 'example', 'example_key',
        'placeholder', 'placeholder_key', 'placeholder_password',
        'xxx', 'xxxx', 'xxxxx', 'yyy', 'zzz',
        'none', 'null', 'false', 'true', 'n/a', 'tbd', 'todo',
        'set_me', 'insert_here', 'fill_in', 'update_me',
        'secret', 'my_secret', 'mysecret', 'my-secret',
        '***', '...', 'redacted', 'hidden', 'masked',
        'empty', '', ' ', 'undefined', 'not_set', 'not-set',
        'your_api_key_here', 'your-api-key', 'sk-xxx', 'pk-xxx',
    })
    
    def __init__(self, rule_engine: RuleEngine):
        self.rule_engine = rule_engine
        self.severity_scorer = SeverityScorer()
        self.remediation_fetcher = RemediationFetcher()
    
    def scan_file(self, file_path: Path) -> List[Dict]:
        """Scan a file for hardcoded secrets with comprehensive FP filtering."""
        findings = []

        # ── Skip entire file if it's a safe context ──
        if self._is_safe_file(file_path):
            return findings
        
        try:
            file_loader = FileLoader(str(file_path.parent))
            content = file_loader.get_file_content(file_path)
            
            if not content:
                return findings
            
            lines = content.split('\n')
            
            for line_num, line in enumerate(lines, 1):
                # Skip binary files and very long lines
                if len(line) > 1000:
                    continue
                
                # Check each secret pattern
                for secret_type, patterns in self.SECRET_PATTERNS.items():
                    for pattern in patterns:
                        try:
                            matches = re.finditer(pattern, line, re.IGNORECASE)
                            for match in matches:
                                # ── Multi-layer false positive detection ──
                                
                                # Layer 1: Line-level FP check
                                if self._is_false_positive_line(line):
                                    continue
                                
                                # Layer 2: Extract and validate secret value
                                matched_text = match.group(0)
                                if len(match.groups()) > 0:
                                    secret_value = match.group(1)
                                    
                                    # Skip empty / too-short values
                                    if not secret_value or len(secret_value) <= 3:
                                        continue

                                    # Skip known placeholder values
                                    if secret_value.lower().strip() in self.PLACEHOLDER_VALUES:
                                        continue

                                    # Skip low-entropy values (not random enough to be real secrets)
                                    if self._calculate_entropy(secret_value) < 2.5 and len(secret_value) < 24:
                                        continue

                                    matched_text = f"{matched_text[:20]}..." if len(matched_text) > 20 else matched_text
                                
                                # Layer 3: Context-aware FP check
                                if self._is_env_lookup(line):
                                    continue
                                
                                # Layer 4: Check surrounding lines for context
                                if self._is_safe_context(lines, line_num):
                                    continue
                                
                                finding = {
                                    'rule_id': f'A02-SECRET-{secret_type.upper()}-{line_num}-{hash(matched_text) % 10000}',
                                    'line_number': line_num,
                                    'line_content': line.strip()[:200],
                                    'match': matched_text[:50],
                                    'file_path': str(file_path),
                                    'severity': 'CRITICAL' if secret_type in ['aws_key', 'private_key'] else 'HIGH',
                                    'owasp_category': 'A02',
                                    'owasp_category_full': 'A02:2021 - Cryptographic Failures',
                                    'description': f'Hardcoded {secret_type.replace("_", " ")} detected in source code',
                                    'recommendation': f'Move {secret_type.replace("_", " ")} to environment variables or secure secret management system',
                                    'confidence': 'high',
                                    'exploitability': 'high',
                                    'secret_type': secret_type,
                                    'scan_type': 'SECRETS',
                                    'type': f'hardcoded_{secret_type}',
                                }
                                
                                severity_score = self.severity_scorer.calculate_severity_score(finding)
                                finding['severity_score'] = severity_score
                                finding['severity'] = self.severity_scorer.get_severity_level(severity_score)
                                
                                try:
                                    remediation = self.remediation_fetcher.get_comprehensive_remediation(finding)
                                    finding['remediation'] = remediation
                                except:
                                    finding['remediation'] = f"Remove hardcoded {secret_type.replace('_', ' ')} and use environment variables"
                                
                                findings.append(finding)
                        except re.error:
                            continue
            
        except Exception:
            pass
        
        return findings

    # ──────────────────────────────────────────────────────────────────
    # File-level filtering
    # ──────────────────────────────────────────────────────────────────

    def _is_safe_file(self, file_path: Path) -> bool:
        """Skip entire files that are known safe contexts."""
        path_str = str(file_path).lower()
        name = file_path.name.lower()

        # Test directories
        if any(part in path_str for part in [
            '/test/', '/tests/', '/testing/', '/fixtures/',
            '/__tests__/', '/spec/', '/__mocks__/',
        ]):
            return True

        # Test files
        if name.startswith('test_') or name.endswith('_test.py') or name.endswith('.test.js'):
            return True

        # Example / docs / sample files
        if any(part in path_str for part in [
            '/docs/', '/examples/', '/example/', '/demo/',
            '/samples/', '/sample/', '/documentation/',
        ]):
            return True

        # Config example files
        if name.endswith('.example') or name.endswith('.sample') or name.endswith('.template'):
            return True
        if name == '.env.example' or name == '.env.sample':
            return True

        # README / changelog / contributing
        if name.startswith('readme') or name in ('changelog.md', 'contributing.md'):
            return True

        # Lock files, compiled, data files
        if name.endswith('.lock') or name.endswith('.min.js') or name.endswith('.map'):
            return True

        return False

    # ──────────────────────────────────────────────────────────────────
    # Line-level false positive detection
    # ──────────────────────────────────────────────────────────────────

    def _is_false_positive_line(self, line: str) -> bool:
        """Check if a line is likely a false positive."""
        line_lower = line.lower().strip()
        
        # Comments
        if line_lower.startswith('#') or line_lower.startswith('//') or line_lower.startswith('/*'):
            return True

        # Docstrings
        if line_lower.startswith('"""') or line_lower.startswith("'''"):
            return True

        # Import statements
        if line_lower.startswith('import ') or line_lower.startswith('from '):
            return True

        # Log/print statements
        if line_lower.lstrip().startswith(('log.', 'logger.', 'logging.', 'print(')):
            return True

        # Type hints / annotations
        if ': str' in line_lower or ': optional' in line_lower:
            if '=' not in line_lower or '= None' in line_lower:
                return True

        return False

    def _is_env_lookup(self, line: str) -> bool:
        """Check if the line is reading from environment/config (not hardcoded)."""
        line_lower = line.lower()
        env_patterns = [
            'os.environ', 'os.getenv', 'environ.get', 'environ[',
            'config[', 'config.get(', 'settings.',
            'getenv(', '.env', 'load_env', 'dotenv',
            'from_env', 'vault.', 'secrets_manager',
            'ssm.get_parameter', 'key_vault',
        ]
        return any(p in line_lower for p in env_patterns)

    def _is_safe_context(self, lines: List[str], line_num: int) -> bool:
        """Check surrounding lines for safe context."""
        # Get ±3 lines context
        start = max(0, line_num - 4)
        end = min(len(lines), line_num + 3)
        context = '\n'.join(lines[start:end]).lower()

        # Function parameter default
        if re.search(r'def\s+\w+\s*\([^)]*(?:password|secret|token|key)\s*=', context):
            return True

        # Comparison / assertion
        if re.search(r'(if|assert|assertEqual|expect)\s+.*(?:password|secret|token|key)\s*==', context):
            return True

        # Schema / model definition
        if any(word in context for word in ['schema', 'model', 'field(', 'column(', 'fields =']):
            return True

        return False

    # ──────────────────────────────────────────────────────────────────
    # Entropy calculation
    # ──────────────────────────────────────────────────────────────────

    @staticmethod
    def _calculate_entropy(s: str) -> float:
        """Calculate Shannon entropy. Real secrets have high entropy (>3.0)."""
        if not s:
            return 0.0
        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1
        length = len(s)
        return -sum((count / length) * math.log2(count / length) for count in freq.values())
