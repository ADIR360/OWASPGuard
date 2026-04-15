"""
CI/CD Pipeline Scanner — detects security issues in CI/CD configuration files.

Scans:
  - GitHub Actions workflows (.github/workflows/*.yml)
  - Jenkinsfile
  - GitLab CI (.gitlab-ci.yml)
  - CircleCI (.circleci/config.yml)

Detects:
  - Hardcoded secrets in pipeline configs
  - Unsafe run commands (shell injection risks)
  - Missing permissions restrictions
  - Usage of untrusted/unpinned third-party actions
  - Script injection via untrusted context variables
  - Overly permissive write permissions
"""
import re
import logging
from pathlib import Path
from typing import Dict, List

log = logging.getLogger(__name__)

# Dangerous GitHub Actions context variables (script injection vectors)
_DANGEROUS_CONTEXTS = [
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.head_commit.message",
    "github.head_ref",
]

# Known untrusted/risky action patterns
_RISKY_ACTIONS = [
    r"actions/checkout@v[12]$",  # old versions missing security fixes
    r".*@master$",  # unpinned to branch
    r".*@main$",    # unpinned to branch
]

# Secret patterns in CI configs
_CI_SECRET_PATTERNS = [
    (r"(?:password|passwd|pwd)\s*[:=]\s*['\"]?[A-Za-z0-9!@#$%^&*]{8,}", "Hardcoded password in CI config"),
    (r"(?:api[_-]?key|apikey)\s*[:=]\s*['\"]?[A-Za-z0-9]{16,}", "Hardcoded API key in CI config"),
    (r"(?:secret|token)\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}", "Hardcoded secret/token in CI config"),
    (r"(?:AWS_ACCESS_KEY_ID|aws_access_key)\s*[:=]\s*AKIA[0-9A-Z]{16}", "Hardcoded AWS access key"),
    (r"(?:AWS_SECRET_ACCESS_KEY|aws_secret_key)\s*[:=]\s*[A-Za-z0-9/+=]{40}", "Hardcoded AWS secret key"),
]


class CICDScanner:
    """Scans CI/CD pipeline configuration files for security issues."""

    def __init__(self):
        self.findings: List[Dict] = []

    def scan_directory(self, project_path: str) -> List[Dict]:
        """Scan a project directory for CI/CD configuration files."""
        self.findings = []
        root = Path(project_path)

        # GitHub Actions
        gh_workflows = root / ".github" / "workflows"
        if gh_workflows.exists():
            for yml_file in gh_workflows.glob("*.yml"):
                self._scan_github_actions(yml_file)
            for yaml_file in gh_workflows.glob("*.yaml"):
                self._scan_github_actions(yaml_file)

        # Jenkinsfile
        jenkinsfile = root / "Jenkinsfile"
        if jenkinsfile.exists():
            self._scan_jenkinsfile(jenkinsfile)

        # GitLab CI
        gitlab_ci = root / ".gitlab-ci.yml"
        if gitlab_ci.exists():
            self._scan_gitlab_ci(gitlab_ci)

        # CircleCI
        circleci = root / ".circleci" / "config.yml"
        if circleci.exists():
            self._scan_circleci(circleci)

        log.info("[CICD] Found %d CI/CD security issues", len(self.findings))
        return self.findings

    def _read_file(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return ""

    def _get_context_snippet(self, lines: list, line_number: int, context: int = 5) -> str:
        """Return up to 2*context+1 lines centred on line_number (1-indexed)."""
        if not lines or line_number < 1:
            return ""
        start = max(0, line_number - 1 - context)
        end   = min(len(lines), line_number + context)
        return "\n".join(lines[start:end])

    def _add_finding(self, file_path: str, line_number: int, vuln_type: str,
                     description: str, severity: str, line_content: str = "",
                     recommendation: str = "", all_lines: list = None):
        snippet = (
            self._get_context_snippet(all_lines, line_number)
            if all_lines
            else line_content
        )
        self.findings.append({
            "file_path": file_path,
            "line_number": line_number,
            "line_content": line_content,
            "code_snippet": snippet,
            "context_window": snippet,
            "vuln_type": vuln_type,
            "description": description,
            "severity": severity,
            "owasp_category": "A05",  # Security Misconfiguration
            "scan_type": "CICD",
            "recommendation": recommendation,
            "remediation": recommendation,
        })

    def _scan_github_actions(self, path: Path):
        """Scan a GitHub Actions workflow file."""
        content = self._read_file(path)
        lines = content.split("\n")
        file_str = str(path)

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            # Check for dangerous context variable usage in run steps
            if "run:" in stripped or "run :" in stripped:
                for ctx in _DANGEROUS_CONTEXTS:
                    ctx_expr = "${{" + ctx + "}}"
                    ctx_expr_spaced = "${{ " + ctx + " }}"
                    if ctx_expr in stripped or ctx_expr_spaced in stripped:
                        safe_rec = "Use an intermediate environment variable: env: SAFE_VAR: " + ctx_expr + ", then reference $SAFE_VAR"
                        self._add_finding(
                            file_str, i, "CI/CD Script Injection",
                            f"Untrusted context variable '{ctx}' used in 'run' step — attacker-controlled input may execute arbitrary commands",
                            "CRITICAL", stripped, safe_rec, all_lines=lines
                        )

            # Check for unpinned or risky actions
            if "uses:" in stripped:
                action_ref = stripped.split("uses:")[-1].strip().strip("'\"")
                for pattern in _RISKY_ACTIONS:
                    if re.match(pattern, action_ref):
                        self._add_finding(
                            file_str, i, "CI/CD Unpinned Action",
                            f"Action '{action_ref}' is not pinned to a specific SHA — supply chain attack risk",
                            "HIGH", stripped,
                            "Pin actions to a full commit SHA: uses: owner/action@SHA256",
                            all_lines=lines
                        )

            # Check for overly permissive permissions
            if "permissions:" in stripped and "write-all" in stripped:
                self._add_finding(
                    file_str, i, "CI/CD Excessive Permissions",
                    "Workflow uses 'write-all' permissions — grants excessive access to the GitHub token",
                    "HIGH", stripped,
                    "Use least-privilege: specify only the exact permissions needed (e.g., contents: read)",
                    all_lines=lines
                )

            # Check for secrets in plain text
            for pattern, desc in _CI_SECRET_PATTERNS:
                if re.search(pattern, stripped, re.IGNORECASE):
                    self._add_finding(
                        file_str, i, "CI/CD Hardcoded Secret",
                        desc, "CRITICAL", stripped,
                        "Use GitHub Secrets: ${{ secrets.SECRET_NAME }}",
                        all_lines=lines
                    )

            # Check for pull_request_target with checkout
            if "pull_request_target" in stripped:
                # Look ahead for checkout of PR code
                lookahead = "\n".join(lines[i:min(i + 10, len(lines))])
                if "actions/checkout" in lookahead and "ref:" in lookahead:
                    self._add_finding(
                        file_str, i, "CI/CD Privileged Workflow Risk",
                        "pull_request_target with checkout of PR code may expose secrets to untrusted code",
                        "CRITICAL", stripped,
                        "Never checkout untrusted PR code in pull_request_target workflows",
                        all_lines=lines
                    )

    def _scan_jenkinsfile(self, path: Path):
        """Scan a Jenkinsfile for security issues."""
        content = self._read_file(path)
        lines = content.split("\n")
        file_str = str(path)

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            # Hardcoded credentials
            for pattern, desc in _CI_SECRET_PATTERNS:
                if re.search(pattern, stripped, re.IGNORECASE):
                    self._add_finding(file_str, i, "CI/CD Hardcoded Secret", desc, "CRITICAL", stripped,
                                      "Use Jenkins credentials binding: withCredentials([...])",
                                      all_lines=lines)

            # Unsafe shell commands
            if re.search(r"sh\s+['\"].*\$\{.*\}", stripped):
                self._add_finding(
                    file_str, i, "CI/CD Shell Injection Risk",
                    "Shell command uses variable interpolation — potential command injection",
                    "HIGH", stripped,
                    "Use parameterized commands or input validation",
                    all_lines=lines
                )

    def _scan_gitlab_ci(self, path: Path):
        """Scan GitLab CI configuration."""
        content = self._read_file(path)
        lines = content.split("\n")
        file_str = str(path)

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            for pattern, desc in _CI_SECRET_PATTERNS:
                if re.search(pattern, stripped, re.IGNORECASE):
                    self._add_finding(file_str, i, "CI/CD Hardcoded Secret", desc, "CRITICAL", stripped,
                                      "Use GitLab CI/CD variables in Settings > CI/CD > Variables",
                                      all_lines=lines)

    def _scan_circleci(self, path: Path):
        """Scan CircleCI configuration."""
        content = self._read_file(path)
        lines = content.split("\n")
        file_str = str(path)

        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            for pattern, desc in _CI_SECRET_PATTERNS:
                if re.search(pattern, stripped, re.IGNORECASE):
                    self._add_finding(file_str, i, "CI/CD Hardcoded Secret", desc, "CRITICAL", stripped,
                                      "Use CircleCI environment variables or contexts",
                                      all_lines=lines)
