"""
Entropy-based secret detection.
Detects high-entropy strings that are likely to be secrets.
"""
import re
import math
from typing import List, Dict
from pathlib import Path


class EntropyScanner:
    """
    Detect secrets using entropy analysis
    
    High-entropy strings are likely to be:
    - API keys
    - Tokens
    - Passwords
    - Cryptographic keys
    """
    
    MIN_ENTROPY = 4.5  # Threshold for high entropy
    MIN_LENGTH = 16
    MAX_LENGTH = 200

    # Common variable names that contain secrets
    SECRET_KEYWORDS = {
        'password', 'passwd', 'pwd', 'secret', 'token', 'api_key',
        'apikey', 'access_key', 'private_key', 'auth', 'credential',
        'aws_key', 'aws_secret', 'api_secret', 'client_secret',
        'bearer', 'signing_key', 'encryption_key', 'auth_token',
    }

    # Patterns that are high-entropy but NOT secrets — suppress these
    _FP_PATTERNS = [
        # UUID v4
        re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$', re.I),
        # SHA-256 / SHA-1 / MD5 hex digest (no variable assignment with secret keyword)
        re.compile(r'^[0-9a-f]{32,64}$', re.I),
        # HTTP/HTTPS URLs
        re.compile(r'^https?://'),
        # File paths
        re.compile(r'^(/[\w./-]+)+$'),
        # Pure whitespace-padded base64 with no alpha variation (e.g. AAAAAAA==)
        re.compile(r'^A{10,}[A-Za-z0-9+/]*={0,2}$'),
        # Long plain-English sentences (low variety)
        re.compile(r'^[a-z ]{30,}$', re.I),
    ]
    
    def calculate_entropy(self, data: str) -> float:
        """
        Calculate Shannon entropy of a string
        
        H(X) = -Σ P(x) * log2(P(x))
        
        Returns:
            Entropy value (0 to 8 for random strings)
        """
        if not data:
            return 0.0
        
        # Count character frequencies
        frequencies = {}
        for char in data:
            frequencies[char] = frequencies.get(char, 0) + 1
        
        # Calculate entropy
        entropy = 0.0
        length = len(data)
        
        for count in frequencies.values():
            probability = count / length
            if probability > 0:
                entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _is_false_positive(self, value: str) -> bool:
        """Return True if value matches a known high-entropy-but-benign pattern."""
        for pattern in self._FP_PATTERNS:
            if pattern.search(value):
                return True
        return False

    def scan_string(self, value: str, var_name: str = '') -> Dict:
        """
        Check if string is likely a secret based on entropy.

        Returns:
            Finding dict if secret detected, None otherwise
        """
        if len(value) < self.MIN_LENGTH or len(value) > self.MAX_LENGTH:
            return None

        # Skip known benign high-entropy patterns
        if self._is_false_positive(value):
            return None

        entropy = self.calculate_entropy(value)
        if entropy < self.MIN_ENTROPY:
            return None

        is_hex = bool(re.match(r'^[0-9a-fA-F]+$', value))
        is_base64 = bool(re.match(r'^[A-Za-z0-9+/]+=*$', value))
        has_secret_keyword = any(kw in var_name.lower() for kw in self.SECRET_KEYWORDS)

        # Require BOTH high entropy + secret keyword to flag as HIGH.
        # Entropy-only match → MEDIUM (lower false-positive risk).
        if not has_secret_keyword and entropy < 5.5:
            return None  # Drop very marginal hits with no keyword context

        # CRITICAL for actual credentials (api keys, tokens, passwords, secrets)
        # HIGH for generic secret keywords
        # MEDIUM for entropy-only matches
        if has_secret_keyword:
            critical_keywords = {'api', 'key', 'token', 'password', 'passwd', 'pwd',
                                 'secret', 'access_key', 'private_key', 'auth',
                                 'credential', 'signing_key', 'encryption_key'}
            var_lower = var_name.lower()
            is_critical = any(kw in var_lower for kw in critical_keywords)
            severity = 'CRITICAL' if is_critical else 'HIGH'
        else:
            severity = 'MEDIUM'

        confidence = min(0.95, entropy / 8.0)
        if has_secret_keyword:
            confidence = min(0.99, confidence + 0.2)

        secret_type = 'unknown'
        if 'api' in var_name.lower() or 'key' in var_name.lower():
            secret_type = 'api_key'
        elif 'token' in var_name.lower():
            secret_type = 'token'
        elif 'password' in var_name.lower() or 'pwd' in var_name.lower():
            secret_type = 'password'
        elif 'secret' in var_name.lower():
            secret_type = 'secret'

        return {
            'type': 'high_entropy_secret',
            'severity': severity,
            'value': value[:20] + '...' if len(value) > 20 else value,
            'entropy': round(entropy, 2),
            'confidence': confidence,
            'is_hex': is_hex,
            'is_base64': is_base64,
            'context': var_name,
            'secret_type': secret_type,
        }
    
    # Files that should NEVER be scanned for secrets
    _SKIP_FILENAMES = frozenset({
        'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
        'composer.lock', 'Gemfile.lock', 'Pipfile.lock', 'poetry.lock',
        'go.sum', 'cargo.lock', 'pubspec.lock',
        '.env.example', '.env.sample',
    })

    def scan_file(self, file_path: Path) -> List[Dict]:
        """Scan file for high-entropy secrets"""
        findings = []

        # Skip lock files, config examples, test files
        name = file_path.name.lower()
        if name in self._SKIP_FILENAMES:
            return []
        if name.endswith('.lock') or name.endswith('.map') or name.endswith('.min.js'):
            return []

        # Skip test/example directories
        path_str = str(file_path).lower()
        if any(d in path_str for d in ['/test/', '/tests/', '/examples/', '/__tests__/', '/node_modules/', '/docs/']):
            return []

        # Skip files where "integrity" hashes are common (package manifests)
        if name in ('package.json',):
            return []
        
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line_num, line in enumerate(f, 1):
                    # Skip comments
                    stripped = line.strip()
                    if stripped.startswith('#') or stripped.startswith('//') or stripped.startswith('/*'):
                        continue
                    # Skip import/require statements
                    if stripped.startswith('import ') or stripped.startswith('from ') or 'require(' in stripped:
                        continue

                    # Look for assignment patterns
                    matches = re.finditer(
                        r'(\w+)\s*[=:]\s*["\']([^"\']{16,})["\']',
                        line
                    )
                    
                    for match in matches:
                        var_name, value = match.groups()
                        
                        # Skip if it's clearly not a secret
                        if value.lower() in ['none', 'null', 'false', 'true', 'placeholder', 'example']:
                            continue

                        # Skip integrity hashes (SRI, npm)
                        if var_name.lower() == 'integrity' or value.startswith('sha256-') or value.startswith('sha512-'):
                            continue
                        
                        result = self.scan_string(value, var_name)
                        
                        if result:
                            secret_type = result.get('secret_type', 'unknown')
                            result['file_path'] = str(file_path)
                            result['line_number'] = line_num
                            result['line_content'] = line.strip()
                            result['rule_id'] = f'ENTROPY-{secret_type}-{line_num}-{hash(value) % 10000}'
                            result['owasp_category'] = 'A02'
                            result['owasp_category_full'] = 'A02:2021 - Cryptographic Failures'
                            result['description'] = f'High-entropy secret detected: {var_name} (entropy: {result["entropy"]})'
                            result['recommendation'] = f'Move {var_name} to environment variables or secure secret management'
                            result['scan_type'] = 'ENTROPY'
                            findings.append(result)
        
        except Exception as e:
            pass
        
        return findings

