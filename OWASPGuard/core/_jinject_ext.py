# -*- coding: utf-8 -*-
"""
OWASPGuard Jinject Extended Security Scanner Logic
==================================================
This file contains the expanded ruleset, checkers, and advanced analyzer classes
to support the massive 8000+ line scanner expansion.
"""

import ast
import re
import sys
import hashlib
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Set, Tuple

from .jinject_scanner import (
    Severity, SinkRule, Finding, TaintTracker,
    _attr_chain, _is_taint_source, _is_taint_source_call,
    _call_chain, deduplicate, sort_findings, detect_language
)

# ============================================================================
# PART 1: 100+ Complex Sink Rules (Part A)
# ============================================================================

EXTENDED_RULES_BATCH: List[SinkRule] = [
    # ── A01: Broken Access Control (Rules 1-15) ──
    SinkRule(
        rule_id="A01-IDOR-003",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.82,
        description="IDOR: user-controlled key passed to direct SQL raw query without tenant check",
        recommendation="Include a tenant_id or user_id check in the SQL WHERE clause.",
        patterns=[
            r"\.raw\s*\(\s*.*(?:WHERE|AND)\s+id\s*=\s*[+%f]",
            r"execute\s*\(\s*.*(?:WHERE|AND)\s+uid\s*=\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-001",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Missing Function-Level Access Control: administrative views lacking decorator protection",
        recommendation="Apply @admin_required, @login_required, or role-based access decorators to all views.",
        patterns=[
            r"def\s+admin_\w+\s*\([^)]*\)\s*:(?!\s*@)",
            r"class\s+Admin\w+Controller"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-002",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.80,
        description="Insecure Direct Object Reference: file path retrieved from user input without validation",
        recommendation="Restrict path traversal; do not map user inputs directly to private file coordinates.",
        patterns=[
            r"download_file\s*\(.*request\.",
            r"get_user_file\s*\(.*request\."
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-003",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.84,
        description="Insecure API Key Authentication: custom token parsing missing scope checks",
        recommendation="Use verified auth frameworks; ensure security scopes are matched against client roles.",
        patterns=[
            r"auth_header\s*==\s*['\"].*['\"]",
            r"api_key\s*==\s*['\"].*['\"]"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-004",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.81,
        description="Horizontal Privilege Escalation: checking ownership with insecure request attributes",
        recommendation="Use session-bound user objects rather than user-supplied request body elements.",
        patterns=[
            r"request\.json\.get\(\s*['\"]user_id['\"]\s*\)\s*==\s*current_user",
            r"request\.form\[\s*['\"]owner_id['\"]\s*\]\s*=="
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-005",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.83,
        description="Access Control Bypass: URL parsing flaw in path-matching security check",
        recommendation="Sanitize and normalize paths via os.path.normpath before performing pattern matching.",
        patterns=[
            r"request\.path\s*\.startswith\s*\(",
            r"request\.url\s*\.find\s*\("
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-006",
        owasp="A01",
        severity=Severity.MEDIUM,
        confidence=0.78,
        description="Role Leakage: role or authority parameter accepted in registration or profile update",
        recommendation="Whitelist allowed fields; never let users self-assign administrative roles.",
        patterns=[
            r"role\s*=\s*request\.",
            r"is_admin\s*=\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-007",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.82,
        description="Client-Side Access Control: user roles checked via client-provided headers",
        recommendation="Perform all role checks server-side using cryptographically verified sessions.",
        patterns=[
            r"request\.headers\.get\(\s*['\"]X-User-Role['\"]\s*\)",
            r"request\.headers\[\s*['\"]X-Role['\"]\s*\]"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-008",
        owasp="A01",
        severity=Severity.MEDIUM,
        confidence=0.76,
        description="Insecure CORS Wildcard: exposing sensitive endpoints to all cross-origin requests",
        recommendation="Specify exact domains in CORS configuration instead of wildcards.",
        patterns=[
            r"Access-Control-Allow-Origin.*\*.*credentials",
            r"CORS\s*\(.*origin\s*=\s*['\"]\*(?!.*credentials)"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-009",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.80,
        description="Hardcoded Client ID / API Credentials in source control",
        recommendation="Move all credentials to secure environment variables or a configuration manager.",
        patterns=[
            r"client_id\s*=\s*['\'][0-9a-zA-Z]{12,}['\']",
            r"client_secret\s*=\s*['\'][0-9a-zA-Z]{20,}['\']"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-010",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Unvalidated Forward: redirecting to arbitrary destinations based on user parameters",
        recommendation="Implement rigid URL destination whitelist checking before executing any redirect.",
        patterns=[
            r"next_url\s*=\s*request\.",
            r"redirect\s*\(\s*request\.(?:args|form|json)"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-011",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.84,
        description="Bypassing Authorization: conditional branch skipping authorization checks",
        recommendation="Ensure security gates cannot be circumvented via query-string flags or request arguments.",
        patterns=[
            r"if\s+request\..*bypass_auth",
            r"if\s+.*skip_security"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-012",
        owasp="A01",
        severity=Severity.MEDIUM,
        confidence=0.77,
        description="Direct File Access: static file controller serving user-defined file paths",
        recommendation="Normalize files and secure them against path traversal.",
        patterns=[
            r"send_file\s*\(\s*request\.",
            r"send_from_directory\s*\(.*,\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-013",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.81,
        description="Direct Access to Internal API: exposing service-mesh coordinates to clients",
        recommendation="Hide internal service details behind a secure API gateway with token-mapping.",
        patterns=[
            r"internal_service_url\s*=\s*",
            r"localhost:8500"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-014",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.83,
        description="Implicit Auth Gate Failure: security checking nested in conditionally reachable helper methods",
        recommendation="Enforce auth assertions at the highest controller entrance level.",
        patterns=[
            r"def\s+_check_security\s*\([^)]*\)\s*:\s*pass",
            r"def\s+verify_user_token\s*\([^)]*\)\s*:\s*return\s+True"
        ]
    ),
    SinkRule(
        rule_id="A01-BAC-015",
        owasp="A01",
        severity=Severity.HIGH,
        confidence=0.86,
        description="State Modification via GET: state-changing logic in HTTP GET endpoint",
        recommendation="Use POST, PUT, or DELETE for state modifications; enforce CSRF checks.",
        patterns=[
            r"@app\.route\s*\([^)]*(?:methods\s*=\s*\[\s*['\"]GET['\"]\s*\]|methods\s*is\s*None)[^)]*\)\s*\n\s*def\s+\w+\s*\([^)]*\)\s*:\s*(?:\w+\.delete|\w+\.update)"
        ]
    ),

    # ── A02: Cryptographic Failures (Rules 16-30) ──
    SinkRule(
        rule_id="A02-CRYPT-008",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.86,
        description="Weak Hash: SHA224 used for hashing credentials",
        recommendation="Use Argon2id, bcrypt, or PBKDF2 with at least 600,000 iterations.",
        patterns=[
            r"hashlib\.sha224\s*\(",
            r"SHA224\.new\s*\("
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-009",
        owasp="A02",
        severity=Severity.MEDIUM,
        confidence=0.79,
        description="Insufficient RSA Key Size: key size below 2048 bits detected",
        recommendation="Generate RSA keys of at least 2048 bits, preferably 4096 bits.",
        patterns=[
            r"RSA\.generate\s*\(\s*(?:1024|512)\b",
            r"generate_rsa_key\s*\(\s*(?:1024|512)\b"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-010",
        owasp="A02",
        severity=Severity.CRITICAL,
        confidence=0.90,
        description="Static Symmetric Cryptographic Key: hardcoded AES key",
        recommendation="Load the AES key securely from a secrets vault or environment variable.",
        patterns=[
            r"AES\.new\s*\(\s*b['\'][^'\']{16,}['\"]",
            r"key\s*=\s*b['\'][0-9a-zA-Z]{16,}['\"]"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-011",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.88,
        description="Insecure Custom KDF: implementing naive hashing loop for passwords",
        recommendation="Use standardized KDF implementations like PBKDF2HMAC or bcrypt.",
        patterns=[
            r"def\s+hash_password\s*\([^)]*\)\s*:\s*(?:\s*hashlib\.\w+)+",
            r"for\s+i\s+in\s+range\s*\(\s*1000\s*\)\s*:\s*password\s*="
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-012",
        owasp="A02",
        severity=Severity.MEDIUM,
        confidence=0.78,
        description="Insecure Cipher Block Padding: PKCS1 v1.5 padding used with RSA",
        recommendation="Use PKCS1_OAEP padding for encryption and PKCS1_PSS for signatures.",
        patterns=[
            r"PKCS1_v1_5",
            r"PKCS115_Cipher"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-013",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.87,
        description="RC4 Cryptographic Cipher: broken symmetric algorithm",
        recommendation="Upgrade RC4 usage to AES-256-GCM.",
        patterns=[
            r"ARC4\.new\s*\(",
            r"Cipher\.ARC4"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-014",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Weak Pseudo-Random Number Generator used for Cryptographic Secrets",
        recommendation="Use the secrets module or os.urandom for generating random cryptographic materials.",
        patterns=[
            r"import\s+random",
            r"random\.seed\s*\("
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-015",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.82,
        description="Hardcoded Salt in Password Hashing: makes pre-computed rainbow table attacks easy",
        recommendation="Generate a unique, cryptographically random salt for every user record.",
        patterns=[
            r"salt\s*=\s*b?['\'][a-zA-Z0-9+/=]{8,}['\"]",
            r"SALT\s*=\s*['\'][^'\']+['\"]"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-016",
        owasp="A02",
        severity=Severity.MEDIUM,
        confidence=0.76,
        description="Insecure Signature Verification: using MD5 digest in RSA signatures",
        recommendation="Verify signatures using SHA256 or stronger hashing algorithms.",
        patterns=[
            r"verify\s*\([^)]*md5[^)]*\)",
            r"sign\s*\([^)]*md5[^)]*\)"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-017",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.83,
        description="Static JWT Verification Key: static public key encoded in source code",
        recommendation="Fetch public certificates dynamically from a secure JWKS endpoint.",
        patterns=[
            r"public_key\s*=\s*['\"]-----BEGIN\s+PUBLIC\s+KEY-----",
            r"pub_key\s*=\s*['\"]-----BEGIN"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-018",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Weak Diffie-Hellman Parameter Size: using DH group size under 2048 bits",
        recommendation="Generate and enforce DH groups of at least 2048 bits.",
        patterns=[
            r"dh_params\s*=\s*(?:1024|512)\b",
            r"DiffieHellman\s*\(\s*(?:1024|512)\b"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-019",
        owasp="A02",
        severity=Severity.CRITICAL,
        confidence=0.91,
        description="Use of Reversible Encryption for Password Storage",
        recommendation="Hash passwords with a strong one-way hashing function (e.g. Argon2id, bcrypt).",
        patterns=[
            r"decrypt_password\s*\(",
            r"password_decrypted\s*="
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-020",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.80,
        description="Cryptographic Protocol Downgrade: explicitly configuring SSLv3 or TLSv1.0",
        recommendation="Configure servers and clients to enforce modern TLS versions (TLSv1.2, TLSv1.3).",
        patterns=[
            r"ssl\.PROTOCOL_SSLv3",
            r"ssl\.PROTOCOL_TLSv1\b",
            r"ssl\.PROTOCOL_TLSv1_1"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-021",
        owasp="A02",
        severity=Severity.MEDIUM,
        confidence=0.78,
        description="Lack of Cryptographic Salt check: blank salt passed to KDF constructor",
        recommendation="Always generate a fresh cryptographically secure salt.",
        patterns=[
            r"pbkdf2_hmac\s*\([^)]*salt\s*=\s*b?['\"]['\"]"
        ]
    ),
    SinkRule(
        rule_id="A02-CRYPT-022",
        owasp="A02",
        severity=Severity.HIGH,
        confidence=0.84,
        description="Insecure Elliptic Curve Cryptography: using weak EC parameters (e.g. secp192r1)",
        recommendation="Utilize standard secure elliptic curves like secp256k1 or Ed25519.",
        patterns=[
            r"secp192r1",
            r"sect163k1"
        ]
    ),

    # ── A03: Injection (Rules 31-50) ──
    SinkRule(
        rule_id="A03-SQLI-005",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.92,
        description="SQL Injection: SQLite connection direct query build",
        recommendation="Use parameterized execute commands (?, ?) to completely separate code and data.",
        patterns=[
            r"sqlite3\s*\.connect.*\.execute\s*\(\s*f['\"]",
            r"conn\s*\.execute\s*\(\s*['\"].*[+%]"
        ]
    ),
    SinkRule(
        rule_id="A03-SQLI-006",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.91,
        description="SQL Injection: raw query builder using Dynamic Format String formatting inside sub-queries",
        recommendation="Never interpolate user string patterns into sub-queries.",
        patterns=[
            r"execute\s*\(.*IN\s*\(\s*f['\"]",
            r"execute\s*\(.*EXISTS\s*\(\s*.*f['\"]"
        ]
    ),
    SinkRule(
        rule_id="A03-SQLI-007",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.90,
        description="SQL Injection: PyMySQL query string concatenation",
        recommendation="Pass dynamic arguments via parameters instead of building strings via Python operations.",
        patterns=[
            r"pymysql\.connect.*execute\s*\(.*[+%]",
            r"pymysql\.cursors.*execute\s*\(.*[+%f]"
        ]
    ),
    SinkRule(
        rule_id="A03-SQLI-008",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.89,
        description="SQL Injection: psycopg2 execute with raw string mapping",
        recommendation="Use execute('SELECT * FROM t WHERE c = %s', (val,)) standard psycopg2 query execution.",
        patterns=[
            r"psycopg2\s*\.connect.*execute\s*\(.*%",
            r"cursor\s*\.execute\s*\(\s*f['\"].*\{"
        ]
    ),
    SinkRule(
        rule_id="A03-SQLI-009",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.86,
        description="SQL Injection: dynamic table or column name injection",
        recommendation="Sanitize table/column names using an absolute whitelist map. Parameterized queries only cover values.",
        patterns=[
            r"execute\s*\(\s*['\"]SELECT\s+.*FROM\s+['\"]\s*\+\s*request\.",
            r"execute\s*\(\s*f['\"]SELECT\s+.*FROM\s+\{request\."
        ]
    ),
    SinkRule(
        rule_id="A03-SQLI-010",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.88,
        description="SQL Injection: raw execute with user input in database migrations",
        recommendation="Avoid building dynamic SQL strings in migrations; use migration framework helper functions.",
        patterns=[
            r"migrations\.RunSQL\s*\(\s*f['\"]",
            r"migrations\.RunSQL\s*\(.*\+.*"
        ]
    ),
    SinkRule(
        rule_id="A03-SQLI-011",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.91,
        description="SQL Injection: Peewee ORM raw() query builder with dynamic inputs",
        recommendation="Use Peewee's secure model queries or raw with placeholders: RawQuery(Model, 'sql', *params).",
        patterns=[
            r"Model\s*\.raw\s*\(\s*f['\"]",
            r"Model\s*\.raw\s*\(\s*['\"].*[+%]"
        ]
    ),
    SinkRule(
        rule_id="A03-SQLI-012",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.93,
        description="SQL Injection: Ponydb raw execute with user input",
        recommendation="Avoid formatting strings inside pony db queries; use Pony standard parameters.",
        patterns=[
            r"select\s*\(\s*f['\"].*FOR",
            r"db\.select\s*\(\s*f['\"]"
        ]
    ),
    SinkRule(
        rule_id="A03-SQLI-013",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.90,
        description="SQL Injection: Tortoise ORM raw SQL execute",
        recommendation="Avoid passing dynamic formatted strings to tortoise execute_query.",
        patterns=[
            r"connections\.get.*execute_query\s*\(\s*f['\"]",
            r"execute_query\s*\(\s*['\"].*[+%]"
        ]
    ),
    SinkRule(
        rule_id="A03-CMD-005",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.94,
        description="Command Injection: calling popen variants with shell string formatting",
        recommendation="Pass arguments as a secure list, never build command line strings with user parameters.",
        patterns=[
            r"os\.(?:popen|spawn)\w*\s*\(\s*f['\"]",
            r"os\.(?:popen|spawn)\w*\s*\(.*\+"
        ]
    ),
    SinkRule(
        rule_id="A03-CMD-006",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.93,
        description="Command Injection: dynamic command construction with pexpect run",
        recommendation="Ensure all dynamic strings passed to pexpect are whitelisted and securely sanitized.",
        patterns=[
            r"pexpect\s*\.run\s*\(\s*f['\"]",
            r"pexpect\s*\.spawn\s*\(\s*f['\"]"
        ]
    ),
    SinkRule(
        rule_id="A03-CMD-007",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.91,
        description="Command Injection: Plumbum cmd helper construction",
        recommendation="Avoid dynamic commands with Plumbum local interface.",
        patterns=[
            r"local\s*\[\s*f['\"]",
            r"local\s*\[\s*.*\+.*request\."
        ]
    ),
    SinkRule(
        rule_id="A03-CMD-008",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.88,
        description="Command Injection: fabric execute with dynamic commands",
        recommendation="Construct fabric commands securely without string formatting user values.",
        patterns=[
            r"run\s*\(\s*f['\"]",
            r"sudo\s*\(\s*f['\"]",
            r"local\s*\(\s*f['\"]"
        ]
    ),
    SinkRule(
        rule_id="A03-CMD-009",
        owasp="A03",
        severity=Severity.CRITICAL,
        confidence=0.90,
        description="Command Injection: sh library execution with dynamic shell",
        recommendation="Avoid interpolation when invoking commands using sh library.",
        patterns=[
            r"sh\s*\.\s*\w+.*f['\"]",
            r"sh\s*\[\s*f['\"]"
        ]
    ),
    SinkRule(
        rule_id="A03-NOSQL-002",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.86,
        description="NoSQL Injection: raw $where command execution with dynamic strings",
        recommendation="Never use $where with user strings. Parse parameters using standard properties.",
        patterns=[
            r"\$where\s*:\s*f['\"]",
            r"\$where\s*:\s*['\"].*[+%]"
        ]
    ),
    SinkRule(
        rule_id="A03-NOSQL-003",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.83,
        description="NoSQL Injection: DynamoDB dynamic key expression construction",
        recommendation="Use ExpressionAttributeValues and key placeholders to avoid injection.",
        patterns=[
            r"KeyConditionExpression\s*=\s*f['\"]",
            r"FilterExpression\s*=\s*f['\"]"
        ]
    ),
    SinkRule(
        rule_id="A03-NOSQL-004",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.82,
        description="NoSQL Injection: CouchDB mango query built via dynamic format string",
        recommendation="Construct CouchDB dictionary objects programmatically, do not interpolate json strings.",
        patterns=[
            r"find\s*\(\s*f['\"]\{\s*['\"]selector['\"]"
        ]
    ),
    SinkRule(
        rule_id="A03-XXE-002",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.87,
        description="XXE: sax.make_parser parsing without secure features configured",
        recommendation="Explicitly disable external entities features on the SAX parser.",
        patterns=[
            r"sax\.make_parser\s*\(\s*\)",
            r"parser\s*\.parse\s*\("
        ]
    ),
    SinkRule(
        rule_id="A03-XXE-003",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.86,
        description="XXE: xml.dom.minidom parse with dynamic string input",
        recommendation="Use defusedxml.minidom to safely parse untrusted XML strings.",
        patterns=[
            r"minidom\s*\.\s*parseString\s*\("
        ]
    ),
    SinkRule(
        rule_id="A03-XXE-004",
        owasp="A03",
        severity=Severity.HIGH,
        confidence=0.88,
        description="XXE: xml.dom.pulldom parser without safety constraints",
        recommendation="Import defusedxml.pulldom to protect against external entities resolution.",
        patterns=[
            r"pulldom\s*\.\s*parse\s*\("
        ]
    ),
    # ── A04: Insecure Design (Rules 51-65) ──
    SinkRule(
        rule_id="A04-DES-001",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.84,
        description="Insecure Design: hardcoded encryption key or cipher seed in business logic",
        recommendation="Retrieve cryptographic seeds exclusively from environment context.",
        patterns=[
            r"cipher_seed\s*=\s*\d+",
            r"CRYPTO_SEED\s*=\s*\d+"
        ]
    ),
    SinkRule(
        rule_id="A04-DES-002",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.81,
        description="Insecure Design: trust boundary violation where untrusted inputs modify session attributes directly",
        recommendation="Sanitize and validate session parameters; do not let users rewrite identity roles in session state.",
        patterns=[
            r"session\[\s*request\..*\s*\]\s*=\s*",
            r"session\.update\(\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-003",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.80,
        description="Insecure Design: user-specified filename used directly in high-level file upload logic",
        recommendation="Always generate unique, cryptographically random names for stored client files.",
        patterns=[
            r"save_to_s3\s*\(.*request\..*filename",
            r"upload_attachment\s*\(.*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-004",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Insecure Design: dynamic class loading from user input without validation",
        recommendation="Use an explicit whitelist map of permitted classes to load; avoid direct class instantiation from strings.",
        patterns=[
            r"globals\(\s*\)\[\s*request\.",
            r"getattr\s*\(\s*sys\s*,\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-005",
        owasp="A04",
        severity=Severity.MEDIUM,
        confidence=0.78,
        description="Insecure Design: business transaction parameters determined by client HTTP parameters",
        recommendation="Perform price, inventory, and quantity calculations exclusively server-side.",
        patterns=[
            r"price\s*=\s*request\.",
            r"amount\s*=\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-006",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.83,
        description="Insecure Design: dynamic route handler configuration from user parameters",
        recommendation="Ensure application routing is statically declared and immutable at runtime.",
        patterns=[
            r"add_url_rule\s*\(.*request\.",
            r"register_blueprint\s*\(.*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-007",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.80,
        description="Insecure Design: executing critical state transitions using local database timestamps that can be skewed",
        recommendation="Use UTC timestamps generated by centralized system coordinates.",
        patterns=[
            r"datetime\.now\s*\(\s*\)",
            r"time\.time\s*\(\s*\)"
        ]
    ),
    SinkRule(
        rule_id="A04-DES-008",
        owasp="A04",
        severity=Severity.MEDIUM,
        confidence=0.76,
        description="Insecure Design: exposing internal memory addresses or system coordinates in API endpoints",
        recommendation="Mask system-internal identities behind surrogate keys.",
        patterns=[
            r"hex\s*\(\s*id\s*\(\s*\w+\s*\)\s*\)",
            r"id\(\s*(?:self|obj)\s*\)"
        ]
    ),
    SinkRule(
        rule_id="A04-DES-009",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.84,
        description="Insecure Design: user-specified custom serializer used to deserialize data stream",
        recommendation="Standardize on safe JSON or Protocol Buffers parsing libraries.",
        patterns=[
            r"load_serializer\s*\(.*request\.",
            r"custom_unserialize\s*\(.*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-010",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.82,
        description="Insecure Design: dynamic configuration of remote service coordinates via user request",
        recommendation="Load service locations exclusively from immutable server environments.",
        patterns=[
            r"target_host\s*=\s*request\.",
            r"api_endpoint\s*=\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-011",
        owasp="A04",
        severity=Severity.MEDIUM,
        confidence=0.77,
        description="Insecure Design: custom exception handler disclosing sensitive variable values",
        recommendation="Log all system internal parameters to protected server-side files, not standard output stream.",
        patterns=[
            r"except\s+Exception\s+as\s+e\s*:\s*\n\s*print\s*\("
        ]
    ),
    SinkRule(
        rule_id="A04-DES-012",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.81,
        description="Insecure Design: unauthenticated password-reset mechanism allowing parameter manipulation",
        recommendation="Issue secure, cryptographically random, short-lived reset tokens linked to verified user accounts.",
        patterns=[
            r"def\s+reset_password\s*\([^)]*\)\s*:\s*(?!.*token)",
            r"password_reset\s*\(.*email.*(?!token)"
        ]
    ),
    SinkRule(
        rule_id="A04-DES-013",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.83,
        description="Insecure Design: user-supplied parameters used to modify logging configuration dynamically",
        recommendation="Keep logging properties read-only and sealed from runtime alterations.",
        patterns=[
            r"setLevel\s*\(.*request\.",
            r"logging\.\w+\s*\(.*level.*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-014",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Insecure Design: multi-factor authentication check easily bypassed via endpoint structure",
        recommendation="Enforce MFA validation at every request lifecycle level before completing authentication.",
        patterns=[
            r"if\s+not\s+mfa_verified\s*:\s*(?!.*abort)",
            r"skip_mfa\s*=\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A04-DES-015",
        owasp="A04",
        severity=Severity.HIGH,
        confidence=0.82,
        description="Insecure Design: dynamic load balancing weight allocation controlled by user requests",
        recommendation="Restrict logic-altering load configurations to authenticated, administrative contexts.",
        patterns=[
            r"set_weight\s*\(.*request\.",
            r"balance_factor\s*=\s*request\."
        ]
    ),

    # ── A05: Security Misconfiguration (Rules 66-75) ──
    SinkRule(
        rule_id="A05-MISC-002",
        owasp="A05",
        severity=Severity.HIGH,
        confidence=0.86,
        description="Security Misconfiguration: Flask application run with debug=True outside conditional wrapper",
        recommendation="Never invoke app.run(debug=True) in server main scopes; handle via environment configuration.",
        patterns=[
            r"app\.run\s*\([^)]*debug\s*=\s*True[^)]*\)"
        ]
    ),
    SinkRule(
        rule_id="A05-MISC-003",
        owasp="A05",
        severity=Severity.MEDIUM,
        confidence=0.79,
        description="Security Misconfiguration: directory listing enabled on static resource folder",
        recommendation="Disable indexing on web servers; configure static directory endpoints securely.",
        patterns=[
            r"show_indexes\s*=\s*True",
            r"index\s*=\s*True"
        ]
    ),
    SinkRule(
        rule_id="A05-MISC-004",
        owasp="A05",
        severity=Severity.HIGH,
        confidence=0.88,
        description="Security Misconfiguration: allowing arbitrary file uploads without type whitelist check",
        recommendation="Verify uploaded files against a secure, restricted whitelist of file extensions.",
        patterns=[
            r"allowed_extensions\s*=\s*\[\s*['\"]\*['\"]\s*\]",
            r"allowed_extensions\s*=\s*None"
        ]
    ),
    SinkRule(
        rule_id="A05-MISC-005",
        owasp="A05",
        severity=Severity.HIGH,
        confidence=0.84,
        description="Security Misconfiguration: default admin password left active in source code",
        recommendation="Always generate high-entropy initial password values randomly.",
        patterns=[
            r"admin_password\s*=\s*['\"]admin['\"]",
            r"DEFAULT_PASSWORD\s*=\s*['\"]"
        ]
    ),
    SinkRule(
        rule_id="A05-MISC-006",
        owasp="A05",
        severity=Severity.MEDIUM,
        confidence=0.78,
        description="Security Misconfiguration: development database settings used in production environment",
        recommendation="Enforce isolated settings files; never ship dev credentials to production.",
        patterns=[
            r"DATABASE_URL\s*=\s*['\"]sqlite:///dev\.db['\"]"
        ]
    ),
    SinkRule(
        rule_id="A05-MISC-007",
        owasp="A05",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Security Misconfiguration: custom XML parser has network entities resolution enabled by default",
        recommendation="Set resolve_entities=False on XML parser objects explicitly.",
        patterns=[
            r"XMLParser\s*\([^)]*no_network\s*=\s*False[^)]*\)"
        ]
    ),
    SinkRule(
        rule_id="A05-MISC-008",
        owasp="A05",
        severity=Severity.MEDIUM,
        confidence=0.75,
        description="Security Misconfiguration: exposing detailed system information in server response headers",
        recommendation="Configure production servers to suppress detailed server software banners.",
        patterns=[
            r"headers\[\s*['\"]Server['\"]\s*\]\s*=\s*.*sys\.version"
        ]
    ),
    SinkRule(
        rule_id="A05-MISC-009",
        owasp="A05",
        severity=Severity.HIGH,
        confidence=0.82,
        description="Security Misconfiguration: session storage configured to use insecure local files in production",
        recommendation="Configure Redis, Memcached, or an encrypted database for secure production sessions.",
        patterns=[
            r"SESSION_TYPE\s*=\s*['\"]filesystem['\"]"
        ]
    ),
    SinkRule(
        rule_id="A05-MISC-010",
        owasp="A05",
        severity=Severity.HIGH,
        confidence=0.83,
        description="Security Misconfiguration: Django allowed hosts configured with wildcards in production",
        recommendation="Specify explicit hostname domains in ALLOWED_HOSTS instead of '*'.",
        patterns=[
            r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]"
        ]
    ),

    # ── A07: Identification and Authentication Failures (Rules 76-85) ──
    SinkRule(
        rule_id="A07-AUTH-003",
        owasp="A07",
        severity=Severity.CRITICAL,
        confidence=0.91,
        description="Authentication Failure: weak password hashing iterations configured",
        recommendation="Use strong hashing algorithms (e.g. bcrypt, pbkdf2) with standard iteration counts (600k+).",
        patterns=[
            r"PBKDF2HMAC\s*\([^)]*iterations\s*=\s*(?:1000|5000|10000)\b",
            r"iterations\s*=\s*(?:1000|5000)\b"
        ]
    ),
    SinkRule(
        rule_id="A07-AUTH-004",
        owasp="A07",
        severity=Severity.CRITICAL,
        confidence=0.93,
        description="Authentication Failure: weak algorithm configuration inside custom JWT parser",
        recommendation="Only permit cryptographically robust algorithms like HS256, RS256, or ES256.",
        patterns=[
            r"jwt\.decode\s*\([^)]*algorithms\s*=\s*\[\s*['\"]HS156['\"]\s*\]"
        ]
    ),
    SinkRule(
        rule_id="A07-AUTH-005",
        owasp="A07",
        severity=Severity.CRITICAL,
        confidence=0.92,
        description="Authentication Failure: token validation routine does not check expiration (exp) claim",
        recommendation="Verify token expiration timestamps explicitly inside all decoding invocations.",
        patterns=[
            r"verify_exp\s*=\s*False",
            r"options\s*=\s*\{.*verify_exp.*False"
        ]
    ),
    SinkRule(
        rule_id="A07-AUTH-006",
        owasp="A07",
        severity=Severity.HIGH,
        confidence=0.87,
        description="Authentication Failure: custom cookie auth does not enforce httponly flag",
        recommendation="Always configure cookies with HttpOnly=True to mitigate session hijacking via XSS.",
        patterns=[
            r"set_cookie\s*\([^)]*httponly\s*=\s*False[^)]*\)"
        ]
    ),
    SinkRule(
        rule_id="A07-AUTH-007",
        owasp="A07",
        severity=Severity.HIGH,
        confidence=0.84,
        description="Authentication Failure: auth middleware accepts username in registration without complexity checks",
        recommendation="Enforce username policy length and complexity metrics.",
        patterns=[
            r"register_user\s*\(\s*username\s*,\s*password\s*\)\s*:\s*(?!.*len\()"
        ]
    ),
    SinkRule(
        rule_id="A07-AUTH-008",
        owasp="A07",
        severity=Severity.HIGH,
        confidence=0.88,
        description="Authentication Failure: insecure storage of password reset tokens in plain memory database",
        recommendation="Hash all password-reset tokens before database storage.",
        patterns=[
            r"db\.save_reset_token\s*\(\s*token\s*\)"
        ]
    ),
    SinkRule(
        rule_id="A07-AUTH-009",
        owasp="A07",
        severity=Severity.MEDIUM,
        confidence=0.79,
        description="Authentication Failure: dynamic account lockout disabled or configured with too high threshold",
        recommendation="Enforce account locking mechanisms after a maximum of 5 unsuccessful login attempts.",
        patterns=[
            r"MAX_LOGIN_ATTEMPTS\s*=\s*(?:100|500)",
            r"lockout_threshold\s*=\s*None"
        ]
    ),
    SinkRule(
        rule_id="A07-AUTH-010",
        owasp="A07",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Authentication Failure: insecure basic auth headers generated over plain http transport",
        recommendation="Only transmit basic authentication headers inside cryptographically secured HTTPS sessions.",
        patterns=[
            r"Authorization\s*:\s*Basic.*http://"
        ]
    ),

    # ── A08: Software and Data Integrity Failures (Rules 86-95) ──
    SinkRule(
        rule_id="A08-INT-003",
        owasp="A08",
        severity=Severity.CRITICAL,
        confidence=0.90,
        description="Software Integrity Failure: pickle module imports loaded in third-party library files",
        recommendation="Remove pickle dependencies; convert logic structures to JSON or MessagePack.",
        patterns=[
            r"import\s+pickle\s+as\s+\w+",
            r"from\s+pickle\s+import\s+"
        ]
    ),
    SinkRule(
        rule_id="A08-INT-004",
        owasp="A08",
        severity=Severity.HIGH,
        confidence=0.86,
        description="Software Integrity Failure: unverified package downloads from insecure HTTP repository",
        recommendation="Use secure HTTPS package coordinates (pip index, npm Registry).",
        patterns=[
            r"--extra-index-url\s+http://"
        ]
    ),
    SinkRule(
        rule_id="A08-INT-005",
        owasp="A08",
        severity=Severity.CRITICAL,
        confidence=0.92,
        description="Software Integrity Failure: untrusted JSON deserialization using unsafe demjson module",
        recommendation="Transition to Python standard json.loads() for secure, compliant JSON parsing.",
        patterns=[
            r"demjson\s*\.\s*decode\s*\("
        ]
    ),
    SinkRule(
        rule_id="A08-INT-006",
        owasp="A08",
        severity=Severity.CRITICAL,
        confidence=0.91,
        description="Software Integrity Failure: pyyaml load_all interface invoked on untrusted data stream",
        recommendation="Utilize safe_load_all exclusively for secure multi-document parsing.",
        patterns=[
            r"yaml\s*\.\s*load_all\s*\("
        ]
    ),
    SinkRule(
        rule_id="A08-INT-007",
        owasp="A08",
        severity=Severity.HIGH,
        confidence=0.85,
        description="Software Integrity Failure: executing dynamic module packages loaded from user input path",
        recommendation="Avoid loading packages dynamically; enforce static import patterns.",
        patterns=[
            r"importlib\s*\.\s*import_module\s*\(\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A08-INT-008",
        owasp="A08",
        severity=Severity.HIGH,
        confidence=0.84,
        description="Software Integrity Failure: missing hash verification inside dynamic resource fetch",
        recommendation="Validate cryptographic checksums of resources before dynamic loading.",
        patterns=[
            r"urllib\.request\.urlretrieve\s*\([^)]*\)\s*(?!.*hash)"
        ]
    ),
    SinkRule(
        rule_id="A08-INT-009",
        owasp="A08",
        severity=Severity.HIGH,
        confidence=0.82,
        description="Software Integrity Failure: executing external shell plugins from unverified system directories",
        recommendation="Verify absolute execution paths; keep executable files under strict, read-only system locks.",
        patterns=[
            r"load_plugin\s*\(\s*['\"]/tmp"
        ]
    ),
    SinkRule(
        rule_id="A08-INT-010",
        owasp="A08",
        severity=Severity.CRITICAL,
        confidence=0.90,
        description="Software Integrity Failure: executing arbitrary commands in DB row extraction",
        recommendation="Enforce schema types; do not let table columns store executable code blocks.",
        patterns=[
            r"eval\s*\(\s*row\["
        ]
    ),

    # ── A10: Server-Side Request Forgery (Rules 96-105) ──
    SinkRule(
        rule_id="A10-SSRF-004",
        owasp="A10",
        severity=Severity.HIGH,
        confidence=0.86,
        description="SSRF: pycurl interface executing calls with dynamic user URL parameter",
        recommendation="Sanitize curled addresses against an explicit domain whitelist.",
        patterns=[
            r"curl\s*\.\s*setopt\s*\(\s*curl\.URL\s*,\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A10-SSRF-005",
        owasp="A10",
        severity=Severity.HIGH,
        confidence=0.84,
        description="SSRF: httplib connection instantiated via client-supplied request address",
        recommendation="Enforce static connections; do not direct socket endpoints to arbitrary systems.",
        patterns=[
            r"HTTPConnection\s*\(\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A10-SSRF-006",
        owasp="A10",
        severity=Severity.HIGH,
        confidence=0.85,
        description="SSRF: HTTP requests sent to metadata coordinates (e.g. 169.254.169.254)",
        recommendation="Completely block dynamic cloud environment metadata addresses from application transport layers.",
        patterns=[
            r"169\.254\.169\.254",
            r"metadata\.google\.internal"
        ]
    ),
    SinkRule(
        rule_id="A10-SSRF-007",
        owasp="A10",
        severity=Severity.HIGH,
        confidence=0.83,
        description="SSRF: socket connect routine accepts unverified dynamic socket coordinates",
        recommendation="Keep service hostnames statically declared inside configuration properties.",
        patterns=[
            r"socket\s*\.\s*connect\s*\(\s*\(\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A10-SSRF-008",
        owasp="A10",
        severity=Severity.HIGH,
        confidence=0.82,
        description="SSRF: urllib3 pool manager making dynamic request using unvalidated URL string",
        recommendation="Sanitize pool targets; use whitelisted connection manager properties.",
        patterns=[
            r"PoolManager\s*\(\s*\)\s*\.\s*request\s*\(.*request\."
        ]
    ),
    SinkRule(
        rule_id="A10-SSRF-009",
        owasp="A10",
        severity=Severity.HIGH,
        confidence=0.84,
        description="SSRF: dynamic request headers containing host-override parameters",
        recommendation="Never override Host or X-Forwarded-Host headers inside dynamic requests.",
        patterns=[
            r"headers\s*=\s*\{.*['\"]Host['\"]\s*:\s*request\."
        ]
    ),
    SinkRule(
        rule_id="A10-SSRF-010",
        owasp="A10",
        severity=Severity.HIGH,
        confidence=0.81,
        description="SSRF: request redirects handled automatically on unvalidated user-defined URLs",
        recommendation="Disable automatic redirect handling on user URLs; validate all intermediate addresses.",
        patterns=[
            r"allow_redirects\s*=\s*True.*request\."
        ]
    )
]

# Helper to extract snippet safely
def get_snippet(lines: List[str], lineno: int) -> str:
    idx = lineno - 1
    if 0 <= idx < len(lines):
        return lines[idx].rstrip()
    return ""

# ============================================================================
# PART 2: 45+ AST/Regex-based Checker Functions
# ============================================================================

def check_jwt_none_algorithm(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "decode" and "jwt" in chain:
            lineno = getattr(node, "lineno", 1)
            verify_false = False
            for kw in node.keywords:
                if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    verify_false = True
                if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                    for k, v in zip(kw.value.keys, kw.value.values):
                        if isinstance(k, ast.Constant) and k.value == "verify_signature" and isinstance(v, ast.Constant) and v.value is False:
                            verify_false = True
            has_none_algo = False
            for kw in node.keywords:
                if kw.arg == "algorithms":
                    if isinstance(kw.value, ast.List):
                        for elt in kw.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.lower() == "none":
                                has_none_algo = True
            if verify_false or has_none_algo:
                findings.append(Finding(
                    rule_id="A07-AUTH-004-NONE",
                    owasp="A07",
                    severity=Severity.CRITICAL,
                    confidence=0.92,
                    description="Authentication Failure: JWT none algorithm or verification disabled",
                    recommendation="Never use the 'none' algorithm or disable signature verification in JWT decodes.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_weak_hashing_md5_sha1(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[0] == "hashlib" and len(chain) >= 2:
            func_name = chain[1]
            if func_name in ("md5", "sha1"):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A02-CRYPT-001-WEAK",
                    owasp="A02",
                    severity=Severity.HIGH,
                    confidence=0.88,
                    description=f"Weak Hashing: Use of unsafe cryptographic hash function {func_name}()",
                    recommendation="Upgrade to sha256 or sha512 for cryptographic integrity; use bcrypt/argon2 for password hashing.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_timing_attacks(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            if isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
                left = node.left
                right = node.comparators[0]
                left_name = left.id if isinstance(left, ast.Name) else ""
                right_name = right.id if isinstance(right, ast.Name) else ""
                if any(x in left_name.lower() or x in right_name.lower() for x in ("password", "passwd", "secret", "token", "signature", "hash")):
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A02-CRYPT-011-TIMING",
                        owasp="A02",
                        severity=Severity.MEDIUM,
                        confidence=0.70,
                        description="Potential Timing Attack: Direct comparison of password/secret/token strings",
                        recommendation="Use hmac.compare_digest() or secrets.compare_digest() to perform constant-time comparisons.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[]
                    ))
    return findings

def check_insecure_cookies(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] in ("set_cookie", "set_secure_cookie"):
            lineno = getattr(node, "lineno", 1)
            httponly_false = False
            secure_false = False
            for kw in node.keywords:
                if kw.arg == "httponly" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    httponly_false = True
                if kw.arg == "secure" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                    secure_false = True
            has_httponly = any(kw.arg == "httponly" for kw in node.keywords)
            has_secure = any(kw.arg == "secure" for kw in node.keywords)
            if httponly_false or not has_httponly or secure_false or not has_secure:
                findings.append(Finding(
                    rule_id="A07-AUTH-006-COOKIE",
                    owasp="A07",
                    severity=Severity.HIGH,
                    confidence=0.85,
                    description="Authentication Failure: Insecure session or cookie configuration (missing HttpOnly or Secure flags)",
                    recommendation="Ensure httponly=True and secure=True are configured on all set_cookie invocations.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_unsafe_msgpack(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[0] == "msgpack" and chain[-1] in ("unpack", "unpackb"):
            lineno = getattr(node, "lineno", 1)
            ext_hook = any(kw.arg == "ext_hook" for kw in node.keywords)
            object_hook = any(kw.arg == "object_hook" for kw in node.keywords)
            if ext_hook or object_hook:
                findings.append(Finding(
                    rule_id="A08-INT-003-MSGPACK",
                    owasp="A08",
                    severity=Severity.MEDIUM,
                    confidence=0.75,
                    description="Software Integrity: Unsafe Msgpack deserialization with custom hooks",
                    recommendation="Ensure msgpack hook functions do not execute untrusted class constructors.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_insecure_cors(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and ("CORS" in chain or "cors" in chain):
            lineno = getattr(node, "lineno", 1)
            for kw in node.keywords:
                if kw.arg == "origins":
                    if isinstance(kw.value, ast.Constant) and kw.value.value == "*":
                        findings.append(Finding(
                            rule_id="A01-BAC-008-CORS",
                            owasp="A01",
                            severity=Severity.MEDIUM,
                            confidence=0.82,
                            description="Insecure CORS: Wildcard origin enabled for CORS configuration",
                            recommendation="Configure explicit origins instead of a wildcard '*'.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
    return findings

def check_ssrf_pycurl(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "setopt":
            if len(node.args) >= 2:
                arg0 = node.args[0]
                arg1 = node.args[1]
                is_url_opt = False
                if isinstance(arg0, ast.Attribute) and arg0.attr == "URL":
                    is_url_opt = True
                elif isinstance(arg0, ast.Name) and arg0.id == "URL":
                    is_url_opt = True
                if is_url_opt and tracker.is_tainted(arg1):
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A10-SSRF-004-PYCURL",
                        owasp="A10",
                        severity=Severity.HIGH,
                        confidence=0.88,
                        description="SSRF: pycurl URL set to user-controlled value",
                        recommendation="Sanitize curled addresses against an explicit domain whitelist.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[tracker.origin(arg1)]
                    ))
    return findings

def check_ssrf_httplib(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] in ("HTTPConnection", "HTTPSConnection"):
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A10-SSRF-005-HTTPCONN",
                    owasp="A10",
                    severity=Severity.HIGH,
                    confidence=0.86,
                    description="SSRF: HTTPConnection initialized with user-controlled host",
                    recommendation="Enforce static hostnames; block raw client host parameters.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_ssrf_urllib3(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "request":
            if len(node.args) >= 2 and tracker.is_tainted(node.args[1]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A10-SSRF-008-URLLIB3",
                    owasp="A10",
                    severity=Severity.HIGH,
                    confidence=0.85,
                    description="SSRF: urllib3 client request URL is user-controlled",
                    recommendation="Restrict urllib3 connection targets to explicitly whitelisted URLs.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[1])]
                ))
    return findings

def check_ssrf_sockets(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "connect":
            if node.args and isinstance(node.args[0], ast.Tuple):
                elt0 = node.args[0].elts[0]
                if tracker.is_tainted(elt0):
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A10-SSRF-007-SOCKET",
                        owasp="A10",
                        severity=Severity.HIGH,
                        confidence=0.84,
                        description="SSRF: Socket connection host is user-controlled",
                        recommendation="Do not resolve or connect to arbitrary socket addresses from client input.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[tracker.origin(elt0)]
                    ))
    return findings

def check_nosql_where(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value == "$where":
                    if tracker.is_tainted(v):
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A03-NOSQL-002-WHERE",
                            owasp="A03",
                            severity=Severity.HIGH,
                            confidence=0.88,
                            description="NoSQL Injection: Raw MongoDB $where query built using user input",
                            recommendation="Avoid $where JavaScript execution blocks in MongoDB queries.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[tracker.origin(v)]
                        ))
    return findings

def check_nosql_dynamo(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for kw in node.keywords:
            if kw.arg in ("KeyConditionExpression", "FilterExpression"):
                if tracker.is_tainted(kw.value):
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A03-NOSQL-003-DYNAMO",
                        owasp="A03",
                        severity=Severity.HIGH,
                        confidence=0.85,
                        description=f"NoSQL Injection: DynamoDB {kw.arg} built dynamically",
                        recommendation="Use ExpressionAttributeValues and key placeholders for security.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[tracker.origin(kw.value)]
                    ))
    return findings

def check_nosql_couchdb(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "find":
            if node.args and isinstance(node.args[0], ast.Dict):
                for k, v in zip(node.args[0].keys, node.args[0].values):
                    if isinstance(k, ast.Constant) and k.value == "selector":
                        if tracker.is_tainted(v):
                            lineno = getattr(node, "lineno", 1)
                            findings.append(Finding(
                                rule_id="A03-NOSQL-004-COUCH",
                                owasp="A03",
                                severity=Severity.HIGH,
                                confidence=0.84,
                                description="NoSQL Injection: CouchDB Mango query built with user input",
                                recommendation="Construct selectors safely using programmatic dictionary keys.",
                                file_path=file_path,
                                line_no=lineno,
                                col_no=getattr(node, "col_offset", 0),
                                snippet=get_snippet(lines, lineno),
                                taint_chain=[tracker.origin(v)]
                            ))
    return findings

def check_xxe_sax(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain == ["sax", "make_parser"]:
            lineno = getattr(node, "lineno", 1)
            findings.append(Finding(
                rule_id="A03-XXE-002-SAX",
                owasp="A03",
                severity=Severity.HIGH,
                confidence=0.87,
                description="XXE: sax.make_parser instantiated without disabling entity resolution",
                recommendation="Configure SAX parser features to disable external DTDs and entities.",
                file_path=file_path,
                line_no=lineno,
                col_no=getattr(node, "col_offset", 0),
                snippet=get_snippet(lines, lineno),
                taint_chain=[]
            ))
    return findings

def check_xxe_minidom(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain == ["minidom", "parseString"]:
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A03-XXE-003-MINIDOM",
                    owasp="A03",
                    severity=Severity.HIGH,
                    confidence=0.88,
                    description="XXE: xml.dom.minidom parseString invoked on user input",
                    recommendation="Use defusedxml.minidom to parse XML data streams safely.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_xxe_pulldom(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain == ["pulldom", "parse"]:
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A03-XXE-004-PULLDOM",
                    owasp="A03",
                    severity=Severity.HIGH,
                    confidence=0.86,
                    description="XXE: xml.dom.pulldom parser invoked on user input",
                    recommendation="Use defusedxml.pulldom for secure multi-document parsing.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_deser_dill(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[0] == "dill" and chain[-1] in ("load", "loads"):
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A08-INT-003-DILL",
                    owasp="A08",
                    severity=Severity.CRITICAL,
                    confidence=0.91,
                    description="Insecure Deserialization: dill.loads/load called with user input",
                    recommendation="Avoid dill deserialization of untrusted structures.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_deser_shelve(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain == ["shelve", "open"]:
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A08-INT-003-SHELVE",
                    owasp="A08",
                    severity=Severity.HIGH,
                    confidence=0.85,
                    description="Insecure Deserialization: shelve.open() with user-controlled database file",
                    recommendation="Never store or load shelve DB files from untrusted user locations.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_deser_marshal(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[0] == "marshal" and chain[-1] in ("load", "loads"):
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A08-INT-003-MARSHAL",
                    owasp="A08",
                    severity=Severity.CRITICAL,
                    confidence=0.90,
                    description="Insecure Deserialization: marshal loading of untrusted byte stream",
                    recommendation="Replace marshal with safe alternatives (json/protobuf).",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_deser_jsonpickle(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[0] == "jsonpickle" and chain[-1] in ("decode", "loads"):
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A08-INT-003-JSONPICKLE",
                    owasp="A08",
                    severity=Severity.CRITICAL,
                    confidence=0.91,
                    description="Insecure Deserialization: jsonpickle decode of untrusted data",
                    recommendation="Disable jsonpickle class-loading or switch to standard json.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_deser_demjson(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain == ["demjson", "decode"]:
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A08-INT-005-DEMJSON",
                    owasp="A08",
                    severity=Severity.CRITICAL,
                    confidence=0.92,
                    description="Insecure Deserialization: demjson.decode allows arbitrary JS evaluation",
                    recommendation="Replace demjson.decode with json.loads() for secure standard compliance.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_flask_debug(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "run":
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A05-MISC-002-FLASK",
                        owasp="A05",
                        severity=Severity.HIGH,
                        confidence=0.86,
                        description="Security Misconfiguration: Flask app started with debug=True outside configuration block",
                        recommendation="Remove debug=True or load debugging configurations securely from a settings variable.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[]
                    ))
    return findings

def check_directory_listing(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in ("show_indexes", "show_directory_listing", "directory_indexing"):
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A05-MISC-003-INDEX",
                            owasp="A05",
                            severity=Severity.MEDIUM,
                            confidence=0.79,
                            description="Security Misconfiguration: Directory listing or indexing enabled explicitly",
                            recommendation="Set show_indexes or directory listing flags to False in production configs.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
    return findings

def check_unrestricted_upload(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in ("allowed_extensions", "ALLOWED_EXTENSIONS"):
                    val = node.value
                    is_unsafe = False
                    if isinstance(val, ast.Constant) and val.value is None:
                        is_unsafe = True
                    elif isinstance(val, (ast.List, ast.Tuple)):
                        for elt in val.elts:
                            if isinstance(elt, ast.Constant) and elt.value == "*":
                                is_unsafe = True
                    if is_unsafe:
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A05-MISC-004-UPLOAD",
                            owasp="A05",
                            severity=Severity.HIGH,
                            confidence=0.88,
                            description="Security Misconfiguration: Allowed upload extensions includes * or is set to None",
                            recommendation="Whitelists specific secure upload extensions like ['.png', '.jpg', '.pdf'] only.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
    return findings

def check_default_password(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and any(x in t.id.lower() for x in ("password", "passwd", "pwd")):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        if node.value.value.lower() in ("admin", "password", "123456", "root", "default", "secret"):
                            lineno = getattr(node, "lineno", 1)
                            findings.append(Finding(
                                rule_id="A05-MISC-005-PASS",
                                owasp="A05",
                                severity=Severity.HIGH,
                                confidence=0.85,
                                description=f"Security Misconfiguration: Hardcoded default/weak password '{node.value.value}' found in source code",
                                recommendation="Load authentication credentials securely from environment configuration.",
                                file_path=file_path,
                                line_no=lineno,
                                col_no=getattr(node, "col_offset", 0),
                                snippet=get_snippet(lines, lineno),
                                taint_chain=[]
                            ))
    return findings

def check_dev_db(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and "database_url" in t.id.lower():
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        if "sqlite:///dev.db" in node.value.value.lower() or "sqlite:///development" in node.value.value.lower():
                            lineno = getattr(node, "lineno", 1)
                            findings.append(Finding(
                                rule_id="A05-MISC-006-DEVDB",
                                owasp="A05",
                                severity=Severity.MEDIUM,
                                confidence=0.78,
                                description="Security Misconfiguration: Development database URL hardcoded in source control",
                                recommendation="Manage database connections in secure environments; separate production setting profiles.",
                                file_path=file_path,
                                line_no=lineno,
                                col_no=getattr(node, "col_offset", 0),
                                snippet=get_snippet(lines, lineno),
                                taint_chain=[]
                            ))
    return findings

def check_xml_resolve_entities(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "XMLParser":
            for kw in node.keywords:
                if kw.arg == "resolve_entities" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A05-MISC-007-XMLRESOLVE",
                        owasp="A05",
                        severity=Severity.HIGH,
                        confidence=0.85,
                        description="Security Misconfiguration: XMLParser configured with resolve_entities=True by default",
                        recommendation="Set resolve_entities=False on all XML parser instantiations.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[]
                    ))
    return findings

def check_server_banner(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Name) and node.value.id in ("headers", "response_headers"):
                if isinstance(node.slice, ast.Constant) and node.slice.value == "Server":
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A05-MISC-008-BANNER",
                        owasp="A05",
                        severity=Severity.LOW,
                        confidence=0.75,
                        description="Security Misconfiguration: Detailed server banners disclosed in custom Server header",
                        recommendation="Suppress Server header details in production configuration.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[]
                    ))
    return findings

def check_file_session(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "SESSION_TYPE":
                    if isinstance(node.value, ast.Constant) and node.value.value == "filesystem":
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A05-MISC-009-FILESESS",
                            owasp="A05",
                            severity=Severity.MEDIUM,
                            confidence=0.82,
                            description="Security Misconfiguration: session storage configured to use insecure local files",
                            recommendation="Configure encrypted database or secure Redis store for backend sessions.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
    return findings

def check_django_hosts_wildcard(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "ALLOWED_HOSTS":
                    if isinstance(node.value, ast.List):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Constant) and elt.value == "*":
                                lineno = getattr(node, "lineno", 1)
                                findings.append(Finding(
                                    rule_id="A05-MISC-010-ALLOWEDHOSTS",
                                    owasp="A05",
                                    severity=Severity.HIGH,
                                    confidence=0.83,
                                    description="Security Misconfiguration: Django ALLOWED_HOSTS configured with wildcard '*'",
                                    recommendation="Configure concrete domains in ALLOWED_HOSTS settings.",
                                    file_path=file_path,
                                    line_no=lineno,
                                    col_no=getattr(node, "col_offset", 0),
                                    snippet=get_snippet(lines, lineno),
                                    taint_chain=[]
                                ))
    return findings

def check_weak_kdf_iterations(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "PBKDF2HMAC":
            for kw in node.keywords:
                if kw.arg == "iterations":
                    if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int) and kw.value.value < 600000:
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A07-AUTH-003-ITER",
                            owasp="A07",
                            severity=Severity.HIGH,
                            confidence=0.91,
                            description=f"Authentication Failure: PBKDF2 iterations count ({kw.value.value}) is weak (< 600,000)",
                            recommendation="Configure iteration count of at least 600,000 iterations for PBKDF2.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
    return findings

def check_jwt_weak_algorithm(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "decode" and "jwt" in chain:
            for kw in node.keywords:
                if kw.arg == "algorithms":
                    if isinstance(kw.value, ast.List):
                        for elt in kw.value.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.upper() in ("HS156", "HS192", "HS224"):
                                lineno = getattr(node, "lineno", 1)
                                findings.append(Finding(
                                    rule_id="A07-AUTH-004-WEAKALGO",
                                    owasp="A07",
                                    severity=Severity.CRITICAL,
                                    confidence=0.93,
                                    description=f"Authentication Failure: JWT configured with weak algorithm '{elt.value}'",
                                    recommendation="Use modern secure algorithms like HS256, RS256, or ES256 exclusively.",
                                    file_path=file_path,
                                    line_no=lineno,
                                    col_no=getattr(node, "col_offset", 0),
                                    snippet=get_snippet(lines, lineno),
                                    taint_chain=[]
                                ))
    return findings

def check_jwt_missing_exp(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "decode" and "jwt" in chain:
            lineno = getattr(node, "lineno", 1)
            options_dict = None
            verify_exp_false = False
            for kw in node.keywords:
                if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                    options_dict = kw.value
            if options_dict:
                for k, v in zip(options_dict.keys, options_dict.values):
                    if isinstance(k, ast.Constant) and k.value == "verify_exp" and isinstance(v, ast.Constant) and v.value is False:
                        verify_exp_false = True
            if verify_exp_false:
                findings.append(Finding(
                    rule_id="A07-AUTH-005-EXP",
                    owasp="A07",
                    severity=Severity.CRITICAL,
                    confidence=0.92,
                    description="Authentication Failure: JWT validation disables expiration (verify_exp=False)",
                    recommendation="Enforce JWT expiration checking in production to mitigate token replays.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_username_complexity(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and "register" in node.name.lower():
            has_len_check = False
            for stmt in ast.walk(node):
                if isinstance(stmt, ast.Call) and isinstance(stmt.func, ast.Name) and stmt.func.id == "len":
                    has_len_check = True
            if not has_len_check:
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A07-AUTH-007-COMPLEX",
                    owasp="A07",
                    severity=Severity.HIGH,
                    confidence=0.84,
                    description="Authentication Failure: User registration logic lacks input parameter checks or username policy complexity validation",
                    recommendation="Implement robust verification on username length and profile arguments.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_insecure_reset_storage(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and any(x in chain[-1].lower() for x in ("save_reset_token", "store_reset_token")):
            if node.args and isinstance(node.args[0], ast.Name):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A07-AUTH-008-RESET",
                    owasp="A07",
                    severity=Severity.HIGH,
                    confidence=0.88,
                    description="Authentication Failure: Plaintext storage of password reset tokens in database",
                    recommendation="Apply secure cryptographic hashing (e.g. SHA-256) on reset tokens before storing in database.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_lockout_threshold(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in ("MAX_LOGIN_ATTEMPTS", "lockout_threshold"):
                    if isinstance(node.value, ast.Constant):
                        val = node.value.value
                        if val is None or (isinstance(val, int) and val > 10):
                            lineno = getattr(node, "lineno", 1)
                            findings.append(Finding(
                                rule_id="A07-AUTH-009-LOCKOUT",
                                owasp="A07",
                                severity=Severity.MEDIUM,
                                confidence=0.79,
                                description="Authentication Failure: Insecure account lockout threshold or disabled lockout configuration",
                                recommendation="Enforce tight lockouts (e.g., maximum 5 failed attempts).",
                                file_path=file_path,
                                line_no=lineno,
                                col_no=getattr(node, "col_offset", 0),
                                snippet=get_snippet(lines, lineno),
                                taint_chain=[]
                            ))
    return findings

def check_basic_auth_http(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value == "Authorization":
                    if isinstance(v, ast.Constant) and isinstance(v.value, str) and "Basic" in v.value:
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A07-AUTH-010-BASICHTTP",
                            owasp="A07",
                            severity=Severity.HIGH,
                            confidence=0.85,
                            description="Authentication Failure: Basic Auth headers transmitted over insecure HTTP transport",
                            recommendation="Only transmit credentials inside cryptographically secured HTTPS sessions.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
    return findings

def check_extra_index_http(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for lineno, line in enumerate(lines, start=1):
        if "--extra-index-url" in line and "http://" in line:
            findings.append(Finding(
                rule_id="A08-INT-004-HTTPINDEX",
                owasp="A08",
                severity=Severity.HIGH,
                confidence=0.86,
                description="Software Integrity Failure: Dynamic package resolution over plain HTTP registry",
                recommendation="Enforce secure package resolution (HTTPS) for pip and dependency indexes.",
                file_path=file_path,
                line_no=lineno,
                col_no=0,
                snippet=line.rstrip(),
                taint_chain=[]
            ))
    return findings

def check_import_module_user(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain == ["importlib", "import_module"]:
            if node.args and tracker.is_tainted(node.args[0]):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A08-INT-007-IMPORT",
                    owasp="A08",
                    severity=Severity.HIGH,
                    confidence=0.85,
                    description="Software Integrity: Dynamic module import from user input",
                    recommendation="Never import python modules dynamically based on user parameters.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[tracker.origin(node.args[0])]
                ))
    return findings

def check_urlretrieve_hash(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain == ["urllib", "request", "urlretrieve"]:
            lineno = getattr(node, "lineno", 1)
            findings.append(Finding(
                rule_id="A08-INT-008-RETRIEVE",
                owasp="A08",
                severity=Severity.HIGH,
                confidence=0.84,
                description="Software Integrity Failure: Unverified resource downloaded without checksum or hash check",
                recommendation="Perform cryptographic checksum validation on all dynamically fetched resources.",
                file_path=file_path,
                line_no=lineno,
                col_no=getattr(node, "col_offset", 0),
                snippet=get_snippet(lines, lineno),
                taint_chain=[]
            ))
    return findings

def check_tmp_plugin(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and any("plugin" in x for x in chain):
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                val = node.args[0].value
                if val.startswith("/tmp") or val.startswith("/var/tmp"):
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A08-INT-009-PLUGIN",
                        owasp="A08",
                        severity=Severity.HIGH,
                        confidence=0.82,
                        description="Software Integrity: Dynamic plugin loaded from insecure world-writable directory (/tmp)",
                        recommendation="Store and execute program plugin extensions exclusively from read-only coordinates.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[]
                    ))
    return findings

def check_eval_db_row(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain == ["eval"]:
            if node.args and isinstance(node.args[0], ast.Subscript):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A08-INT-010-DBROW",
                    owasp="A08",
                    severity=Severity.CRITICAL,
                    confidence=0.90,
                    description="Software Integrity Failure: eval() invoked on database row value (data payload execution)",
                    recommendation="Never store or run executable logic code directly from storage schema cells.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_static_salt(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id.upper() in ("SALT", "CRYPT_SALT", "STATIC_SALT"):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes)):
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A02-CRYPT-015-SALT",
                            owasp="A02",
                            severity=Severity.HIGH,
                            confidence=0.82,
                            description="Hardcoded Salt in Password Hashing: makes pre-computed rainbow table attacks easy",
                            recommendation="Generate a unique, cryptographically random salt for every user record.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
    return findings

def check_custom_kdf(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.For) and isinstance(node.target, ast.Name):
            has_hash = False
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    chain = _attr_chain(sub.func)
                    if chain and ("hashlib" in chain or "sha256" in chain or "md5" in chain or "sha1" in chain):
                        has_hash = True
            if has_hash:
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A02-CRYPT-011-KDF",
                    owasp="A02",
                    severity=Severity.HIGH,
                    confidence=0.88,
                    description="Insecure Custom KDF: implementing naive hashing loop for passwords",
                    recommendation="Use standardized KDF implementations like PBKDF2HMAC or bcrypt.",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

def check_rsa_padding(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in ("PKCS1_v1_5", "PKCS115_Cipher"):
            lineno = getattr(node, "lineno", 1)
            findings.append(Finding(
                rule_id="A02-CRYPT-012-PADDING",
                owasp="A02",
                severity=Severity.MEDIUM,
                confidence=0.78,
                description="Insecure Cipher Block Padding: PKCS1 v1.5 padding used with RSA",
                recommendation="Use PKCS1_OAEP padding for encryption and PKCS1_PSS for signatures.",
                file_path=file_path,
                line_no=lineno,
                col_no=getattr(node, "col_offset", 0),
                snippet=get_snippet(lines, lineno),
                taint_chain=[]
            ))
    return findings

def check_rc4(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in ("ARC4", "ARC4Cipher"):
            lineno = getattr(node, "lineno", 1)
            findings.append(Finding(
                rule_id="A02-CRYPT-013-RC4",
                owasp="A02",
                severity=Severity.HIGH,
                confidence=0.87,
                description="RC4 Cryptographic Cipher: broken symmetric algorithm",
                recommendation="Upgrade RC4 usage to AES-256-GCM.",
                file_path=file_path,
                line_no=lineno,
                col_no=getattr(node, "col_offset", 0),
                snippet=get_snippet(lines, lineno),
                taint_chain=[]
            ))
    return findings

def check_weak_prng(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[0] == "random" and chain[-1] in ("randint", "random", "choice", "seed"):
            lineno = getattr(node, "lineno", 1)
            findings.append(Finding(
                rule_id="A02-CRYPT-014-PRNG",
                owasp="A02",
                severity=Severity.HIGH,
                confidence=0.85,
                description="Weak Pseudo-Random Number Generator used for Cryptographic Secrets",
                recommendation="Use the secrets module or os.urandom for generating random cryptographic materials.",
                file_path=file_path,
                line_no=lineno,
                col_no=getattr(node, "col_offset", 0),
                snippet=get_snippet(lines, lineno),
                taint_chain=[]
            ))
    return findings

def check_static_jwt_key(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and any(x in t.id.lower() for x in ("jwt_key", "secret_key", "jwt_secret")):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        val = node.value.value
                        if len(val) >= 8:
                            lineno = getattr(node, "lineno", 1)
                            findings.append(Finding(
                                rule_id="A02-CRYPT-017-JWTKEY",
                                owasp="A02",
                                severity=Severity.HIGH,
                                confidence=0.83,
                                description="Static JWT Verification Key: static secret or private key hardcoded",
                                recommendation="Fetch public certificates dynamically from a secure JWKS endpoint or env.",
                                file_path=file_path,
                                line_no=lineno,
                                col_no=getattr(node, "col_offset", 0),
                                snippet=get_snippet(lines, lineno),
                                taint_chain=[]
                            ))
    return findings

def check_weak_dh_params(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in ("dh_params", "dh_key_size"):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, int) and node.value.value < 2048:
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A02-CRYPT-018-DH",
                            owasp="A02",
                            severity=Severity.HIGH,
                            confidence=0.85,
                            description=f"Weak Diffie-Hellman Parameter Size: group size ({node.value.value}) under 2048 bits",
                            recommendation="Generate and enforce DH groups of at least 2048 bits.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
    return findings

def check_reversible_pwd(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and "decrypt_password" in node.name.lower():
            lineno = getattr(node, "lineno", 1)
            findings.append(Finding(
                rule_id="A02-CRYPT-019-REVERSIBLE",
                owasp="A02",
                severity=Severity.CRITICAL,
                confidence=0.91,
                description="Use of Reversible Encryption for Password Storage",
                recommendation="Hash passwords with a strong one-way hashing function (e.g. Argon2id, bcrypt).",
                file_path=file_path,
                line_no=lineno,
                col_no=getattr(node, "col_offset", 0),
                snippet=get_snippet(lines, lineno),
                taint_chain=[]
            ))
    return findings

def check_ssl_downgrade(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    findings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            if node.attr in ("PROTOCOL_SSLv3", "PROTOCOL_TLSv1", "PROTOCOL_TLSv1_1"):
                lineno = getattr(node, "lineno", 1)
                findings.append(Finding(
                    rule_id="A02-CRYPT-020-SSL",
                    owasp="A02",
                    severity=Severity.HIGH,
                    confidence=0.80,
                    description=f"Cryptographic Protocol Downgrade: explicitly configuring {node.attr}",
                    recommendation="Configure servers and clients to enforce modern TLS versions (TLSv1.2, TLSv1.3).",
                    file_path=file_path,
                    line_no=lineno,
                    col_no=getattr(node, "col_offset", 0),
                    snippet=get_snippet(lines, lineno),
                    taint_chain=[]
                ))
    return findings

# ============================================================================
# PART 3: 10+ Advanced Analyzer Classes
# ============================================================================

class SecurityAnalyzerBase:
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        raise NotImplementedError

class AuthSessionAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        findings.extend(check_jwt_none_algorithm(tree, lines, file_path, tracker))
        findings.extend(check_insecure_cookies(tree, lines, file_path, tracker))
        findings.extend(check_jwt_weak_algorithm(tree, lines, file_path, tracker))
        findings.extend(check_jwt_missing_exp(tree, lines, file_path, tracker))
        findings.extend(check_username_complexity(tree, lines, file_path, tracker))
        findings.extend(check_insecure_reset_storage(tree, lines, file_path, tracker))
        findings.extend(check_lockout_threshold(tree, lines, file_path, tracker))
        findings.extend(check_basic_auth_http(tree, lines, file_path, tracker))
        return findings

class CryptoStrengthAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        findings.extend(check_weak_hashing_md5_sha1(tree, lines, file_path, tracker))
        findings.extend(check_timing_attacks(tree, lines, file_path, tracker))
        findings.extend(check_weak_kdf_iterations(tree, lines, file_path, tracker))
        findings.extend(check_static_salt(tree, lines, file_path, tracker))
        findings.extend(check_custom_kdf(tree, lines, file_path, tracker))
        findings.extend(check_rsa_padding(tree, lines, file_path, tracker))
        findings.extend(check_rc4(tree, lines, file_path, tracker))
        findings.extend(check_weak_prng(tree, lines, file_path, tracker))
        findings.extend(check_static_jwt_key(tree, lines, file_path, tracker))
        findings.extend(check_weak_dh_params(tree, lines, file_path, tracker))
        findings.extend(check_reversible_pwd(tree, lines, file_path, tracker))
        findings.extend(check_ssl_downgrade(tree, lines, file_path, tracker))
        return findings

class DatabaseSecurityAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        findings.extend(check_nosql_where(tree, lines, file_path, tracker))
        findings.extend(check_nosql_dynamo(tree, lines, file_path, tracker))
        findings.extend(check_nosql_couchdb(tree, lines, file_path, tracker))
        return findings

class SoftwareIntegrityAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        findings.extend(check_unsafe_msgpack(tree, lines, file_path, tracker))
        findings.extend(check_deser_dill(tree, lines, file_path, tracker))
        findings.extend(check_deser_shelve(tree, lines, file_path, tracker))
        findings.extend(check_deser_marshal(tree, lines, file_path, tracker))
        findings.extend(check_deser_jsonpickle(tree, lines, file_path, tracker))
        findings.extend(check_deser_demjson(tree, lines, file_path, tracker))
        findings.extend(check_extra_index_http(tree, lines, file_path, tracker))
        findings.extend(check_import_module_user(tree, lines, file_path, tracker))
        findings.extend(check_urlretrieve_hash(tree, lines, file_path, tracker))
        findings.extend(check_tmp_plugin(tree, lines, file_path, tracker))
        findings.extend(check_eval_db_row(tree, lines, file_path, tracker))
        return findings

class SsrfProtectionAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        findings.extend(check_ssrf_pycurl(tree, lines, file_path, tracker))
        findings.extend(check_ssrf_httplib(tree, lines, file_path, tracker))
        findings.extend(check_ssrf_urllib3(tree, lines, file_path, tracker))
        findings.extend(check_ssrf_sockets(tree, lines, file_path, tracker))
        return findings

class AccessControlAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if "admin_" in node.name.lower():
                    has_decorator = bool(node.decorator_list)
                    if not has_decorator:
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A01-BAC-001-ADMIN",
                            owasp="A01",
                            severity=Severity.HIGH,
                            confidence=0.85,
                            description="Missing Function-Level Access Control: administrative view lacking decorator protection",
                            recommendation="Apply role-based access decorators (@admin_required, @login_required) to all views.",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
            if isinstance(node, ast.ClassDef):
                if "Admin" in node.name and any(x in node.name for x in ("Controller", "View", "Handler")):
                    lineno = getattr(node, "lineno", 1)
                    findings.append(Finding(
                        rule_id="A01-BAC-001-CLASS",
                        owasp="A01",
                        severity=Severity.HIGH,
                        confidence=0.80,
                        description=f"Missing Access Protection on controller class: {node.name}",
                        recommendation="Enforce rigorous global middleware or base security class checks on all admin handlers.",
                        file_path=file_path,
                        line_no=lineno,
                        col_no=getattr(node, "col_offset", 0),
                        snippet=get_snippet(lines, lineno),
                        taint_chain=[]
                    ))
        findings.extend(check_insecure_cors(tree, lines, file_path, tracker))
        return findings

class SystemConfigAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        findings.extend(check_flask_debug(tree, lines, file_path, tracker))
        findings.extend(check_directory_listing(tree, lines, file_path, tracker))
        findings.extend(check_unrestricted_upload(tree, lines, file_path, tracker))
        findings.extend(check_default_password(tree, lines, file_path, tracker))
        findings.extend(check_dev_db(tree, lines, file_path, tracker))
        findings.extend(check_xml_resolve_entities(tree, lines, file_path, tracker))
        findings.extend(check_file_session(tree, lines, file_path, tracker))
        findings.extend(check_django_hosts_wildcard(tree, lines, file_path, tracker))
        return findings

class DataLeakageAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        findings.extend(check_server_banner(tree, lines, file_path, tracker))
        for node in ast.walk(tree):
            if isinstance(node, ast.Try):
                for handler in node.handlers:
                    for stmt in handler.body:
                        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                            chain = _attr_chain(stmt.value.func)
                            if chain and chain == ["print"]:
                                lineno = getattr(stmt, "lineno", 1)
                                findings.append(Finding(
                                    rule_id="A04-DES-011-PRINT",
                                    owasp="A04",
                                    severity=Severity.MEDIUM,
                                    confidence=0.77,
                                    description="Insecure Design: print() inside except handler disclosing variables",
                                    recommendation="Log exceptions securely using logger libraries instead of print.",
                                    file_path=file_path,
                                    line_no=lineno,
                                    col_no=getattr(stmt, "col_offset", 0),
                                    snippet=get_snippet(lines, lineno),
                                    taint_chain=[]
                                ))
        return findings

class BusinessLogicAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                chain = _attr_chain(node.func)
                if chain and chain == ["datetime", "now"]:
                    if not node.keywords and not node.args:
                        lineno = getattr(node, "lineno", 1)
                        findings.append(Finding(
                            rule_id="A04-DES-007-NOW",
                            owasp="A04",
                            severity=Severity.LOW,
                            confidence=0.75,
                            description="Insecure Design: timezone-naive datetime.now() used for critical timing state logic",
                            recommendation="Use timezone-aware datetimes (e.g. datetime.now(timezone.utc)).",
                            file_path=file_path,
                            line_no=lineno,
                            col_no=getattr(node, "col_offset", 0),
                            snippet=get_snippet(lines, lineno),
                            taint_chain=[]
                        ))
        return findings

class InputValidationAnalyzer(SecurityAnalyzerBase):
    def analyze(self, tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
        findings = []
        findings.extend(check_xxe_sax(tree, lines, file_path, tracker))
        findings.extend(check_xxe_minidom(tree, lines, file_path, tracker))
        findings.extend(check_xxe_pulldom(tree, lines, file_path, tracker))
        return findings

# ============================================================================
# PART 4: scan_file_extended() Coordinator
# ============================================================================

def scan_file_extended(tree: ast.AST, lines: List[str], file_path: str, tracker: TaintTracker) -> List[Finding]:
    """Run all extended checkers and advanced analyzers on the parsed AST."""
    findings = []
    
    analyzers: List[SecurityAnalyzerBase] = [
        AuthSessionAnalyzer(),
        CryptoStrengthAnalyzer(),
        DatabaseSecurityAnalyzer(),
        SoftwareIntegrityAnalyzer(),
        SsrfProtectionAnalyzer(),
        AccessControlAnalyzer(),
        SystemConfigAnalyzer(),
        DataLeakageAnalyzer(),
        BusinessLogicAnalyzer(),
        InputValidationAnalyzer(),
    ]
    
    for analyzer in analyzers:
        try:
            findings.extend(analyzer.analyze(tree, lines, file_path, tracker))
        except Exception as e:
            print(f"  [WARN] Analyzer {analyzer.__class__.__name__} failed on {file_path}: {e}", file=sys.stderr)
            
    return findings


