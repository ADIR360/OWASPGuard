"""
OWASP A02: Cryptographic Failures Scanner
"""
import re
from pathlib import Path
from typing import List, Dict

class CryptoScanner:
    """
    Detect cryptographic failures (OWASP A02:2021)
    
    Patterns:
    - Weak hash algorithms (MD5, SHA1)
    - Weak encryption (DES, ECB mode)
    - Hardcoded secrets
    - Insecure random number generation
    """
    
    WEAK_HASHES = ['MD5', 'SHA1', 'md5', 'sha1', 'md4', 'sha0']
    WEAK_CIPHERS = ['DES', 'RC4', '3DES', 'Blowfish', 'RC2']
    INSECURE_MODES = ['ECB']
    
    def scan_file(self, file_path: Path) -> List[Dict]:
        """Scan for cryptographic issues"""
        # Never scan auto-generated / lock files — their base64 integrity hashes
        # contain cipher-name substrings (RC2, DES, etc.) that are not real usage.
        if self._should_skip_file(file_path):
            return []

        findings = []

        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
        except:
            return []

        findings.extend(self._check_weak_hashes(content, file_path))
        findings.extend(self._check_weak_encryption(content, file_path))
        findings.extend(self._check_insecure_random(content, file_path))
        findings.extend(self._check_hardcoded_secrets(content, file_path))
        findings.extend(self._check_weak_ssl_tls(content, file_path))

        return findings
    
    def _check_weak_hashes(self, content: str, file_path: Path) -> List[Dict]:
        """Check for weak hash algorithms"""
        findings = []
        lines = content.split('\n')
        
        for i, line in enumerate(lines):
            for weak_hash in self.WEAK_HASHES:
                # Check for usage (not just in comments)
                if weak_hash in line and not line.strip().startswith('#'):
                    # Exclude false positives
                    if ('hashlib.' + weak_hash.lower() in line or 
                        weak_hash + '(' in line or
                        'hashlib.new("' + weak_hash.lower() in line.lower()):
                        findings.append({
                            'rule_id': f'A02-HASH-{i}-{hash(line) % 10000}',
                            'type': 'weak_hash_algorithm',
                            'severity': 'HIGH',
                            'line_number': i + 1,
                            'line_content': line.strip(),
                            'file_path': str(file_path),
                            'owasp_category': 'A02',
                            'owasp_category_full': 'A02:2021 - Cryptographic Failures',
                            'description': f'Weak hash algorithm: {weak_hash}',
                            'algorithm': weak_hash,
                            'confidence': 0.95,
                            'recommendation': 'Use SHA-256, SHA-3, or bcrypt for password hashing',
                            'scan_type': 'SAST'
                        })
        
        return findings
    
    # Files that should NEVER be scanned for algorithm names:
    # lock files and package manifests contain base64 integrity hashes where
    # cipher names (RC2, DES, RC4…) appear as random substrings inside the
    # hash value — they are pure data, not executable code.
    SKIP_FILENAMES = {
        'package-lock.json', 'yarn.lock', 'npm-shrinkwrap.json',
        'shrinkwrap.json', 'package-lock.v2.json',
        'pipfile.lock', 'poetry.lock', 'gemfile.lock', 'composer.lock',
        'cargo.lock', 'pubspec.lock', 'pnpm-lock.yaml', 'go.sum',
    }
    SKIP_EXTENSIONS = {'.min.js', '.min.css', '.map', '.lock', '.pyc'}

    # Path-segments that indicate auto-generated / vendor code
    SKIP_PATH_SEGMENTS = {
        'node_modules', '.venv', 'venv', 'site-packages',
        'vendor', 'dist', 'build', '__pycache__',
    }

    def _should_skip_file(self, file_path: Path) -> bool:
        """Return True when the file should never be scanned for weak-cipher names."""
        name = file_path.name.lower()
        # 1. Exact filename match (case-insensitive)
        if name in self.SKIP_FILENAMES:
            return True
        # 2. Extension match
        for ext in self.SKIP_EXTENSIONS:
            if name.endswith(ext):
                return True
        # 3. Path-segment match (node_modules, .venv, vendor, …)
        parts = {p.lower() for p in file_path.parts}
        if parts & self.SKIP_PATH_SEGMENTS:
            return True
        return False

    # Patterns that indicate a cipher name appears as EXECUTABLE CODE rather
    # than as a substring in a data value (hash, URL, comment, string literal).
    # A match must satisfy the word-boundary test AND at least one of these
    # code-context indicators.
    _CIPHER_CODE_CONTEXTS = re.compile(
        r'(?:\.new\s*\(|import\s+|from\s+|=\s*\w+\.new|cipher\s*=|encrypt|decrypt|AES|Cipher)',
        re.IGNORECASE,
    )

    def _check_weak_encryption(self, content: str, file_path: Path) -> List[Dict]:
        """Check for weak encryption algorithms in executable source code.

        Three-layer false-positive guard:
          Layer 1 — File-level skip (lock files, minified JS, node_modules)
          Layer 2 — Line-level skip (base64 integrity hashes, comments)
          Layer 3 — Code-context check (cipher must appear next to actual
                     code tokens like .new(), import, cipher=, encrypt, etc.)
        """
        findings = []

        # Layer 1: skip entire file if it's auto-generated / vendor / lock
        if self._should_skip_file(file_path):
            return findings

        lines = content.split('\n')

        for i, line in enumerate(lines):
            stripped = line.strip()

            # Layer 2a: skip comment lines
            if stripped.startswith('#') or stripped.startswith('//'):
                continue

            # Layer 2b: skip integrity / checksum hash lines in ANY format
            # Matches:  "integrity": "sha512-abc123=="
            #           "sha256-abc123==" / sha1/md5 variants
            if re.search(
                r'(?:"integrity"\s*:\s*)?"?(sha\d+|md5)-[A-Za-z0-9+/=]{10,}"?',
                line, re.IGNORECASE
            ):
                continue

            # Layer 2c: skip lines that are obviously JSON data values
            # (a long base64/hex value inside quotes with no code syntax)
            if re.search(r'"[A-Za-z0-9+/=]{40,}"', line):
                continue

            # Check for weak ciphers using word-boundary regex so "RC2" inside
            # "cRC2DoNUA6" (base64) does NOT match, but "RC2.new(" DOES.
            for cipher in self.WEAK_CIPHERS:
                pattern = r'\b' + re.escape(cipher) + r'\b'
                if not re.search(pattern, line, re.IGNORECASE):
                    continue

                # Layer 3: require a code-context indicator on the same line.
                # This eliminates false positives where the cipher name appears
                # as a raw word in a URL, comment, or JSON string literal.
                if not self._cipher_is_in_code_context(line, cipher):
                    continue

                findings.append({
                    'rule_id': f'A02-CIPHER-{i}-{abs(hash(line)) % 10000}',
                    'type': 'weak_encryption',
                    'severity': 'CRITICAL',
                    'line_number': i + 1,
                    'line_content': stripped,
                    'file_path': str(file_path),
                    'owasp_category': 'A02',
                    'owasp_category_full': 'A02:2021 - Cryptographic Failures',
                    'description': f'Weak encryption algorithm: {cipher}',
                    'algorithm': cipher,
                    'confidence': 0.95,
                    'recommendation': 'Use AES-256-GCM or ChaCha20-Poly1305',
                    'scan_type': 'SAST'
                })

            # Check for ECB mode
            for mode in self.INSECURE_MODES:
                if mode in line and ('MODE_' + mode in line or 'mode=' + mode.lower() in line.lower()):
                    findings.append({
                        'rule_id': f'A02-MODE-{i}-{abs(hash(line)) % 10000}',
                        'type': 'insecure_encryption_mode',
                        'severity': 'CRITICAL',
                        'line_number': i + 1,
                        'line_content': stripped,
                        'file_path': str(file_path),
                        'owasp_category': 'A02',
                        'owasp_category_full': 'A02:2021 - Cryptographic Failures',
                        'description': f'Insecure encryption mode: {mode}',
                        'mode': mode,
                        'confidence': 0.95,
                        'recommendation': 'Use CBC or GCM mode with proper IV',
                        'scan_type': 'SAST'
                    })

        return findings

    def _cipher_is_in_code_context(self, line: str, cipher: str) -> bool:
        """Return True only when the cipher name appears in executable-code context.

        A cipher name that stands alone in a string literal, URL, or integrity
        hash is a false positive.  We require at least one of:
          • A method call:         RC2.new(  /  DES.new(  /  Cipher.new(
          • A crypto import:       import RC2 / from Crypto.Cipher import RC2
          • An assignment:         cipher = RC2 / key = DES
          • Functional keywords:   encrypt(  /  decrypt(  /  cipher  / key
        """
        # If the cipher name only appears inside a quoted string with no code
        # around it, it is most likely a data value (URL, comment, JSON field).
        # Strategy: remove the cipher token and check if the rest of the line
        # contains code-syntax indicators.
        code_indicators = [
            '.new(', '(', 'import ', 'from ', '= ', 'cipher', 'encrypt',
            'decrypt', 'key', 'iv', 'mode', 'block', 'algorithm',
        ]
        # Remove common JSON/data-only patterns
        clean = re.sub(r'"[^"]{30,}"', '', line)   # strip long quoted strings
        clean = re.sub(r"'[^']{30,}'", '', clean)   # strip long single-quoted strings
        clean_lower = clean.lower()

        # If after stripping long strings the cipher name is gone → it was
        # embedded inside a data value (FP)
        cipher_pattern = r'\b' + re.escape(cipher) + r'\b'
        if not re.search(cipher_pattern, clean, re.IGNORECASE):
            return False

        # Now check for code-context indicators in the cleaned line
        return any(ind in clean_lower for ind in code_indicators)

    
    def _check_insecure_random(self, content: str, file_path: Path) -> List[Dict]:
        """Check for insecure random number generation"""
        findings = []
        
        # Pattern: Using random module for security purposes
        insecure_patterns = [
            r'random\.random\(',
            r'random\.randint\(',
            r'Math\.random\(',
            r'random\.choice\(',
        ]
        
        lines = content.split('\n')
        
        for i, line in enumerate(lines):
            for pattern in insecure_patterns:
                if re.search(pattern, line):
                    # Check context for security usage
                    context_lines = '\n'.join(lines[max(0, i-3):min(i+3, len(lines))])
                    
                    security_keywords = ['token', 'password', 'secret', 'key', 'salt', 'nonce', 'session']
                    
                    if any(keyword in context_lines.lower() for keyword in security_keywords):
                        findings.append({
                            'rule_id': f'A02-RAND-{i}-{hash(line) % 10000}',
                            'type': 'insecure_random',
                            'severity': 'HIGH',
                            'line_number': i + 1,
                            'line_content': line.strip(),
                            'file_path': str(file_path),
                            'owasp_category': 'A02',
                            'owasp_category_full': 'A02:2021 - Cryptographic Failures',
                            'description': 'Insecure random number generator for security purpose',
                            'confidence': 0.8,
                            'recommendation': 'Use secrets module (Python) or crypto.randomBytes (Node.js)',
                            'scan_type': 'SAST'
                        })
        
        return findings
    
    def _check_hardcoded_secrets(self, content: str, file_path: Path) -> List[Dict]:
        """Check for hardcoded cryptographic secrets"""
        findings = []
        
        # Pattern: Hardcoded keys, passwords, secrets
        secret_patterns = [
            r'(?:password|secret|key|token)\s*=\s*["\']([^"\']{8,})["\']',
            r'PRIVATE_KEY\s*=\s*["\']',
            r'API_KEY\s*=\s*["\']',
            r'SECRET_KEY\s*=\s*["\']',
        ]
        
        lines = content.split('\n')
        
        for i, line in enumerate(lines):
            for pattern in secret_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    # Skip if it's a comment or example
                    if line.strip().startswith('#') or 'example' in line.lower() or 'placeholder' in line.lower():
                        continue
                    
                    findings.append({
                        'rule_id': f'A02-SECRET-{i}-{hash(line) % 10000}',
                        'type': 'hardcoded_secret',
                        'severity': 'CRITICAL',
                        'line_number': i + 1,
                        'line_content': line.strip()[:100],  # Truncate for security
                        'file_path': str(file_path),
                        'owasp_category': 'A02',
                        'owasp_category_full': 'A02:2021 - Cryptographic Failures',
                        'description': 'Hardcoded cryptographic secret detected',
                        'confidence': 0.9,
                        'recommendation': 'Store secrets in environment variables or secure vault',
                        'scan_type': 'SAST'
                    })
        
        return findings
    
    def _check_weak_ssl_tls(self, content: str, file_path: Path) -> List[Dict]:
        """Check for weak SSL/TLS configurations"""
        findings = []
        
        # Pattern: Disabled SSL verification
        weak_ssl_patterns = [
            r'verify\s*=\s*False',
            r'VERIFY_SSL\s*=\s*False',
            r'ssl\._create_unverified_context',
            r'rejectUnauthorized\s*:\s*false',
        ]
        
        lines = content.split('\n')
        
        for i, line in enumerate(lines):
            for pattern in weak_ssl_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append({
                        'rule_id': f'A02-SSL-{i}-{hash(line) % 10000}',
                        'type': 'weak_ssl_tls',
                        'severity': 'HIGH',
                        'line_number': i + 1,
                        'line_content': line.strip(),
                        'file_path': str(file_path),
                        'owasp_category': 'A02',
                        'owasp_category_full': 'A02:2021 - Cryptographic Failures',
                        'description': 'SSL/TLS verification disabled',
                        'confidence': 0.9,
                        'recommendation': 'Enable SSL certificate verification',
                        'scan_type': 'SAST'
                    })
        
        return findings

