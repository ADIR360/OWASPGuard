"""
Infrastructure-as-Code (IaC) Scanner — detects security issues in infrastructure configs.

Scans:
  - Dockerfile / docker-compose.yml
  - Terraform (.tf files)
  - Kubernetes manifests (.yaml/.yml with apiVersion)
  - CloudFormation templates

Detects:
  - Running containers as root
  - Exposed/unnecessary ports
  - Missing health checks
  - Overly permissive IAM policies
  - Unencrypted storage
  - Missing resource limits
  - Insecure base images
  - Privileged containers
"""
import re
import logging
from pathlib import Path
from typing import Dict, List

log = logging.getLogger(__name__)


class IaCScanner:
    """Scans Infrastructure-as-Code files for security misconfigurations."""

    def __init__(self):
        self.findings: List[Dict] = []

    def scan_directory(self, project_path: str) -> List[Dict]:
        """Scan a project for IaC files and return findings."""
        self.findings = []
        root = Path(project_path)

        # Dockerfiles
        for df in root.rglob("Dockerfile*"):
            if df.is_file():
                self._scan_dockerfile(df)

        # docker-compose
        for dc in root.rglob("docker-compose*.yml"):
            if dc.is_file():
                self._scan_docker_compose(dc)
        for dc in root.rglob("docker-compose*.yaml"):
            if dc.is_file():
                self._scan_docker_compose(dc)

        # Terraform
        for tf in root.rglob("*.tf"):
            if tf.is_file():
                self._scan_terraform(tf)

        # Kubernetes manifests
        for yml in root.rglob("*.yml"):
            if yml.is_file() and self._is_k8s_manifest(yml):
                self._scan_kubernetes(yml)
        for yml in root.rglob("*.yaml"):
            if yml.is_file() and self._is_k8s_manifest(yml):
                self._scan_kubernetes(yml)

        log.info("[IaC] Found %d infrastructure security issues", len(self.findings))
        return self.findings

    def _read_file(self, path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return ""

    def _is_k8s_manifest(self, path: Path) -> bool:
        """Check if a YAML file is a Kubernetes manifest."""
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")[:500]
            return "apiVersion:" in content and "kind:" in content
        except Exception:
            return False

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
            "scan_type": "IAC",
            "recommendation": recommendation,
            "remediation": recommendation,
        })

    # ─── Dockerfile ───────────────────────────────────────────────

    def _scan_dockerfile(self, path: Path):
        content = self._read_file(path)
        lines = content.split("\n")
        fp = str(path)

        has_user = False
        has_healthcheck = False

        for i, line in enumerate(lines, 1):
            stripped = line.strip().upper() if line.strip() else ""
            raw = line.strip()

            # Running as root (no USER instruction)
            if stripped.startswith("USER ") and "ROOT" not in stripped:
                has_user = True

            # HEALTHCHECK
            if stripped.startswith("HEALTHCHECK"):
                has_healthcheck = True

            # Using latest tag
            if stripped.startswith("FROM ") and ":latest" in raw.lower():
                self._add_finding(
                    fp, i, "IaC Unpinned Base Image",
                    f"Dockerfile uses ':latest' tag — non-deterministic builds, potential supply chain risk",
                    "MEDIUM", raw,
                    "Pin to a specific version: e.g. FROM python:3.11-slim",
                    all_lines=lines
                )

            # ADD instead of COPY (can fetch remote URLs)
            if stripped.startswith("ADD ") and ("http://" in raw or "https://" in raw):
                self._add_finding(
                    fp, i, "IaC Insecure ADD",
                    "ADD with remote URL downloads unverified content — use COPY + verified downloads instead",
                    "MEDIUM", raw,
                    "Use COPY for local files, or RUN curl/wget with checksum verification for remote files",
                    all_lines=lines
                )

            # Secrets in ENV
            if stripped.startswith("ENV "):
                if re.search(r"(password|secret|token|api_key|private_key)\s*=", raw, re.IGNORECASE):
                    self._add_finding(
                        fp, i, "IaC Hardcoded Secret in Dockerfile",
                        "Secrets exposed in Dockerfile ENV instruction — visible in image layers",
                        "HIGH", raw,
                        "Use Docker secrets, build args with --secret, or runtime environment variables",
                        all_lines=lines
                    )

            # Running with --privileged or SYS_ADMIN
            if "privileged" in raw.lower() or "sys_admin" in raw.lower():
                self._add_finding(
                    fp, i, "IaC Privileged Container",
                    "Container runs with elevated privileges — full host access",
                    "CRITICAL", raw,
                    "Remove --privileged flag, use minimal required capabilities with --cap-add",
                    all_lines=lines
                )

            # Expose on potentially sensitive ports
            if stripped.startswith("EXPOSE "):
                ports = re.findall(r"\d+", raw)
                sensitive = {"22", "23", "3306", "5432", "6379", "27017", "11211"}
                for port in ports:
                    if port in sensitive:
                        self._add_finding(
                            fp, i, "IaC Sensitive Port Exposed",
                            f"Port {port} exposed — database/service ports should not be publicly accessible",
                            "MEDIUM", raw,
                            f"Remove EXPOSE {port} or ensure proper network isolation",
                            all_lines=lines
                        )

        # Missing USER instruction (running as root)
        if not has_user and lines:
            self._add_finding(
                fp, len(lines), "IaC Running as Root",
                "Dockerfile does not set a non-root USER — container runs as root by default",
                "HIGH", "",
                "Add 'USER nonroot' instruction after installing dependencies",
                all_lines=lines
            )

        # Missing HEALTHCHECK
        if not has_healthcheck and lines:
            self._add_finding(
                fp, len(lines), "IaC Missing Healthcheck",
                "No HEALTHCHECK defined — orchestrators cannot detect unhealthy containers",
                "LOW", "",
                "Add HEALTHCHECK instruction: HEALTHCHECK CMD curl -f http://localhost/ || exit 1",
                all_lines=lines
            )

    # ─── docker-compose ───────────────────────────────────────────

    def _scan_docker_compose(self, path: Path):
        content = self._read_file(path)
        lines = content.split("\n")
        fp = str(path)

        for i, line in enumerate(lines, 1):
            raw = line.strip()

            if "privileged: true" in raw:
                self._add_finding(
                    fp, i, "IaC Privileged Container",
                    "Service runs in privileged mode — full host access",
                    "CRITICAL", raw,
                    "Remove 'privileged: true' and use specific capabilities",
                    all_lines=lines
                )

            if re.search(r"(password|secret|token)\s*:", raw, re.IGNORECASE):
                if not re.search(r"\$\{.*\}", raw):
                    self._add_finding(
                        fp, i, "IaC Hardcoded Secret",
                        "Hardcoded credential in docker-compose — use .env files or secrets",
                        "HIGH", raw,
                        "Use environment variables: ${SECRET_NAME} or Docker secrets",
                        all_lines=lines
                    )

            if "network_mode: host" in raw:
                self._add_finding(
                    fp, i, "IaC Host Network Mode",
                    "Container uses host network — bypasses Docker network isolation",
                    "HIGH", raw,
                    "Use bridge or custom Docker networks for isolation",
                    all_lines=lines
                )

    # ─── Terraform ────────────────────────────────────────────────

    def _scan_terraform(self, path: Path):
        content = self._read_file(path)
        lines = content.split("\n")
        fp = str(path)

        for i, line in enumerate(lines, 1):
            raw = line.strip()

            # Overly permissive IAM
            if '"*"' in raw and "actions" in raw.lower():
                self._add_finding(
                    fp, i, "IaC Overly Permissive IAM",
                    "IAM policy uses wildcard (*) actions — violates least privilege principle",
                    "HIGH", raw,
                    "Specify exact required actions instead of wildcard",
                    all_lines=lines
                )

            # Unencrypted storage
            if "encrypted" in raw.lower() and ("false" in raw.lower()):
                self._add_finding(
                    fp, i, "IaC Unencrypted Storage",
                    "Storage resource has encryption disabled — data at rest is unprotected",
                    "HIGH", raw,
                    "Set encrypted = true or enable default encryption",
                    all_lines=lines
                )

            # Public access
            if "publicly_accessible" in raw.lower() and "true" in raw.lower():
                self._add_finding(
                    fp, i, "IaC Public Access Enabled",
                    "Resource is publicly accessible — exposed to the internet",
                    "CRITICAL", raw,
                    "Set publicly_accessible = false unless explicitly required",
                    all_lines=lines
                )

            # Hardcoded secrets
            if re.search(r"(password|secret_key|access_key)\s*=\s*\"[^$]", raw, re.IGNORECASE):
                self._add_finding(
                    fp, i, "IaC Hardcoded Secret in Terraform",
                    "Hardcoded credential in Terraform config — use variables or secret manager",
                    "CRITICAL", raw,
                    "Use var.password with terraform.tfvars or a secrets manager (Vault, AWS Secrets Manager)",
                    all_lines=lines
                )

            # Security group with 0.0.0.0/0
            if "0.0.0.0/0" in raw and "cidr" in raw.lower():
                self._add_finding(
                    fp, i, "IaC Open Security Group",
                    "Security group allows traffic from 0.0.0.0/0 — unrestricted access",
                    "HIGH", raw,
                    "Restrict CIDR blocks to known IP ranges",
                    all_lines=lines
                )

    # ─── Kubernetes ───────────────────────────────────────────────

    def _scan_kubernetes(self, path: Path):
        content = self._read_file(path)
        lines = content.split("\n")
        fp = str(path)

        for i, line in enumerate(lines, 1):
            raw = line.strip()

            if "privileged: true" in raw:
                self._add_finding(
                    fp, i, "IaC Privileged Pod",
                    "Kubernetes pod runs in privileged mode — can escape container isolation",
                    "CRITICAL", raw,
                    "Set privileged: false and use specific security context capabilities",
                    all_lines=lines
                )

            if "runAsRoot: true" in raw or ("runAsUser:" in raw and ": 0" in raw):
                self._add_finding(
                    fp, i, "IaC Running as Root",
                    "Pod runs as root user — container escape risk",
                    "HIGH", raw,
                    "Set runAsNonRoot: true and specify a non-root runAsUser",
                    all_lines=lines
                )

            if "hostNetwork: true" in raw:
                self._add_finding(
                    fp, i, "IaC Host Network",
                    "Pod uses host network namespace — breaks network isolation",
                    "HIGH", raw,
                    "Remove hostNetwork: true and use Kubernetes services",
                    all_lines=lines
                )

            if "hostPID: true" in raw or "hostIPC: true" in raw:
                self._add_finding(
                    fp, i, "IaC Host Namespace Sharing",
                    "Pod shares host PID/IPC namespace — can see/interact with host processes",
                    "HIGH", raw,
                    "Remove hostPID/hostIPC: true",
                    all_lines=lines
                )

            # Missing resource limits
            if "resources:" in raw:
                # Look ahead for limits
                has_limits = False
                for j in range(i, min(i + 5, len(lines))):
                    if "limits:" in lines[j - 1]:
                        has_limits = True
                        break
                if not has_limits:
                    self._add_finding(
                        fp, i, "IaC Missing Resource Limits",
                        "Container has no resource limits — can consume all node resources (DoS risk)",
                        "MEDIUM", raw,
                        "Add resources.limits with cpu and memory constraints",
                        all_lines=lines
                    )
