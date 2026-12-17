<div align="center">

# 🛡️ OWASPGuard

### Offline-first application security scanning with graph-based analysis and local AI triage

[![Python 3.11+](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React 18](https://img.shields.io/badge/React-18.2-61DAFB?logo=react&logoColor=black)](https://react.dev)
[![LightGBM](https://img.shields.io/badge/LightGBM-ML-green?logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCI+PC9zdmc+)](https://lightgbm.readthedocs.io)
[![Ollama](https://img.shields.io/badge/Ollama-phi3:mini-white?logo=data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHdpZHRoPSIyNCIgaGVpZ2h0PSIyNCI+PC9zdmc+)](https://ollama.com)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](https://docker.com)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**OWASPGuard** is an open-source application security scanner built to help developers and small teams find and triage security issues in their repositories. It combines OWASP-focused static analysis, dependency checks, configuration and secrets scanning, CI/CD and infrastructure-as-code checks, plus AI-assisted finding review. Its graph neural network analyzes code structure and data flow, while a local multi-agent AI council can review ambiguous findings. Scans and model inference are designed to run locally; optional vulnerability-data updates may use network access.

[Getting Started](#-quick-start) · [Architecture](#-architecture-overview) · [Scanning Phases](#-the-6-phase-scanning-pipeline) · [AI Engine](#-ai-ml-intelligence-layer) · [API Reference](#-api-reference) · [Deployment](#-deployment)

---

</div>

## 📋 Table of Contents

- [Why OWASPGuard?](#-why-owaspguard)
- [Key Features](#-key-features)
- [GitHub Actions](#-github-actions)
- [Architecture Overview](#-architecture-overview)
- [The 6-Phase Scanning Pipeline](#-the-6-phase-scanning-pipeline)
  - [Phase 1: SAST — Static Application Security Testing](#phase-1-sast--static-application-security-testing)
  - [Phase 2: SCA — Software Composition Analysis](#phase-2-sca--software-composition-analysis)
  - [Phase 3: Configuration & Secrets Scanning](#phase-3-configuration--secrets-scanning)
  - [Phase 4: Post-Processing & AI Verification](#phase-4-post-processing--ai-verification)
  - [Phase 5: CI/CD Pipeline Security](#phase-5-cicd-pipeline-security)
  - [Phase 6: Infrastructure-as-Code (IaC) Scanning](#phase-6-infrastructure-as-code-iac-scanning)
- [AI/ML Intelligence Layer](#-aiml-intelligence-layer)
  - [ML Vulnerability Classifier](#1-ml-vulnerability-classifier-lightgbm)
  - [Graph Neural Network](#2-graph-neural-network)
  - [HuggingFace Transformer Models](#3-huggingface-transformer-models)
  - [Ollama AI Verifier](#4-ollama-ai-verifier-phi3mini)
  - [Exploitability Engine](#5-exploitability-engine)
  - [AI Security Council](#6-ai-security-council-advanced)
- [OWASP Top 10 Coverage](#-owasp-top-10-coverage)
- [Frontend Dashboard](#-frontend-dashboard)
- [API Reference](#-api-reference)
- [Database Architecture](#-database-architecture)
- [Quick Start](#-quick-start)
- [Deployment](#-deployment)
- [Project Structure](#-project-structure)
- [Tech Stack](#-tech-stack)
- [Contributing](#-contributing)

---

## 🎯 Why OWASPGuard?

Traditional SAST tools drown developers in false positives — often **60–80%** of findings are noise. OWASPGuard solves this by layering AI verification on top of comprehensive scanning:

| Problem | OWASPGuard Solution |
|---------|-------------------|
| Too many false positives | AI-powered per-finding verification with **phi3:mini** auto-suppresses FPs with ≥80% confidence |
| Single-dimension scanning | **6 specialized scanning phases** covering code, dependencies, configs, secrets, CI/CD, and IaC |
| No exploit context | **Exploitability Engine** generates context-aware PoC exploits and impact assessments via LLMs |
| Manual triage overhead | **ML classifier** trained on **50,000+** labeled examples pre-scores every finding |
| Stale CVE databases | **OSV integration** with live data from NVD, GitHub Advisory, and Google OSV covering PyPI, npm, and Maven ecosystems |
| No vulnerability lifecycle | Full **DETECTED → REDETECTED → FIXED → IGNORED** lifecycle tracking with audit events |

---

## ✨ Key Features

- **🔍 6-Phase Deep Scanning** — SAST, SCA, Config/Secrets, Post-processing, CI/CD, and IaC
- **🔎 Layered SAST** — OWASPGuard's existing scanners run alongside Semgrep's OWASP Top 10 rules
- **🧠 GNN Triage** — Suppresses code-scanner findings only when they match a GNN-reconstructed taint path by CWE or vulnerability type and the sink assessment is explicitly below threshold
- **🤖 AI False Positive Elimination** — Per-finding LLM verification using Ollama (phi3:mini, 2.2GB model)
- **🧠 ML Classification** — LightGBM models trained on **50,000+** labeled code examples across **9 vulnerability categories**
- **🔬 Exploitability Engine** — AI-generated Proof-of-Concept exploits, attack scenarios, and impact assessments
- **🏛️ AI Security Council** — 5-agent adversarial debate system (Mistral 7B, DeepSeek Coder 7B, Phi-3 Mini, StarCoder2 7B) for ambiguous findings
- **📊 OWASP Top 10 Mapped** — All **9 OWASP Top 10 categories** scanned with dedicated scanners
- **📦 Real-time SCA** — Offline OSV database (~282MB) with version-aware CVE matching for Python, JavaScript, and Java dependencies
- **🔐 JWT Authentication** — Argon2id password hashing, role-based access control (Admin/Developer/Viewer)
- **📄 PDF Reports** — Professional security reports with executive summaries, severity breakdowns, and remediation guidance
- **🖥️ Modern Dashboard** — React 18 + Vite frontend with dark theme, glassmorphism, and real-time analytics
- **🐳 Docker Ready** — Multi-stage Dockerfile with Node.js frontend build and Python API
- **🔄 Auto-Scan** — Background worker for scheduled repository scanning with configurable intervals

## ⚙️ GitHub Actions

The component-specific workflows run on pushes and pull requests targeting `main`, and can also be started manually; each scans the repository that owns that workflow and uploads a redacted JSON artifact retained for 7 days. The scheduled `daily_security_scan.yml` workflow instead discovers every active GitHub repository connected in OWASPGuard, then scans each repository in its own GitHub Actions job. Reports are stored as Actions artifacts, not in the OWASPGuard application database.

| Workflow | Task |
|---|---|
| `sast.yml` | SAST scan, followed by the GNN workflow |
| `gnn.yml` | Standalone/manual GNN scan, or reusable GNN scan that uses SAST findings as context |
| `sca.yml` | Dependency vulnerability scan |
| `secrets.yml` | Secrets and environment/configuration scan |
| `cicd.yml` | CI/CD configuration scan |
| `iac.yml` | Infrastructure-as-code scan |
| `daily_security_scan.yml` | Daily/manual matrix scan of all active repositories connected in OWASPGuard |
| `reusable_repository_scan.yml` | Reusable all-component workflow for one target repository |

`daily_security_scan.yml` runs all six components once per day at 02:17 UTC, or manually. It discovers active GitHub repositories through a protected OWASPGuard API endpoint, then scans up to five repositories concurrently. For each repository, SAST runs OWASPGuard's existing scanners and Semgrep (`p/owasp-top-ten`), followed by GNN, SCA, secrets/configuration, CI/CD, and IaC scans. Semgrep downloads its public ruleset, while source scanning runs locally with metrics disabled. The SAST artifact retains the pre-GNN findings; the GNN artifact contains the final combined findings and an audit list of code findings it suppressed. GNN suppresses only code findings on its reconstructed taint path with a matching CWE or canonical vulnerability type when sink confidence is below threshold. Missing GNN evidence, unsupported languages, non-code findings, and findings without a reliable type/CWE match remain in the combined report.

SCA checks the OSV feed when its local database is empty or more than one day old. The scanner code and checked-in CWE mappings are fetched from the configured `scanner_ref` on every run; CWE data is not downloaded from MITRE at runtime.

### Configure all-connected repository scans

1. Set `OWASPGUARD_ACTIONS_API_KEY` in the OWASPGuard API server environment to a long random value.
2. In the OWASPGuard GitHub repository, add an Actions variable named `OWASPGUARD_API_BASE_URL` with the public HTTPS API base URL, ending in `/api` (for example `https://owaspguard.example.com/api`).
3. Add a GitHub Actions secret named `OWASPGUARD_ACTIONS_API_KEY` with the same value configured on the API server.
4. Connect repositories in the OWASPGuard UI. The workflow scans active GitHub repositories from that connected list. Public repositories can be cloned without a PAT; private repositories use the PAT already stored for that repository in OWASPGuard.

The PAT is not a workflow-dispatch input or matrix value. The workflow retrieves only the selected repository's clone credential from the protected API during that repository's job and does not print it. If the API key is missing or the API cannot be reached, discovery fails; if one repository's clone fails, the other matrix jobs continue and the overall Actions run reports failure. GitHub-hosted runners need HTTPS access to the OWASPGuard API; for a private API, configure both jobs to use a self-hosted runner with network access. GitHub matrix jobs are capped at 256 repositories; discovery fails rather than silently skipping extras. Reports are stored as per-repository GitHub Actions artifacts for 7 days, and the Actions summary shows the target repository and scanned commit.

The reusable workflow can also be called directly from a target repository when that repo is not registered in OWASPGuard. Set `semgrep_config` to another public ruleset or a rules file in the target repository. If the OWASPGuard scanner repository is private, configure a read-only `scanner_repo_token` secret for the workflow caller.

The dashboard scan forms also let users select one or more scanner pipelines to run locally through the API. All pipelines are selected by default; when SAST and GNN are both selected, SAST runs first and its findings are passed to GNN. This UI path does not dispatch GitHub Actions.

The API also has a separate local scheduler for registered repositories. It runs only while the API server is running, defaults to an 8-hour interval, and persists results in its configured database (SQLite at `OWASPGuard/api/owaspguard.db` unless `DATABASE_URL` overrides it). It currently skips unchanged commits and does not enable GNN by default, so it may duplicate work performed by scheduled GitHub Actions. Reports omit source lines and matched values. Findings are report-only; a scan does not fail merely because it finds an issue. The AI analysis workflow and GNN retraining are deferred until an AI runtime and curated training data are configured.

---

## 🏗 Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                        OWASPGuard Platform                          │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  ┌──────────────────┐    ┌──────────────────────────────────────┐   │
│  │  React Frontend  │◀──▶│         FastAPI Backend              │   │
│  │  (Vite + React)  │    │         /api/* endpoints             │   │
│  │                  │    │                                      │   │
│  │  • Dashboard     │    │  ┌─────────────────────────────────┐ │   │
│  │  • Analytics     │    │  │       Scan Orchestrator          │ │   │
│  │  • Repositories  │    │  │                                 │ │   │
│  │  • Scan Results  │    │  │  Phase 1: SAST Scanners         │ │   │
│  │  • Vuln Detail   │    │  │  Phase 2: SCA (OSV + CVE)       │ │   │
│  │  • Settings      │    │  │  Phase 3: Config + Secrets      │ │   │
│  │  • PDF Reports   │    │  │  Phase 4: Post-Processing + AI  │ │   │
│  └──────────────────┘    │  │  Phase 5: CI/CD Pipeline        │ │   │
│                          │  │  Phase 6: IaC Security          │ │   │
│                          │  └─────────────────────────────────┘ │   │
│                          │                                      │   │
│                          │  ┌─────────────────────────────────┐ │   │
│                          │  │     AI/ML Intelligence Layer    │ │   │
│                          │  │                                 │ │   │
│                          │  │  • LightGBM + CodeBERT          │ │   │
│                          │  │  • Graph Neural Network         │ │   │
│                          │  │  • Ollama Verifier              │ │   │
│                          │  │  • AI Security Council          │ │   │
│                          │  └─────────────────────────────────┘ │   │
│                          │                                      │   │
│                          │  ┌─────────────────────────────────┐ │   │
│                          │  │        Data Layer               │ │   │
│                          │  │  • SQLite/PostgreSQL (Findings) │ │   │
│                          │  │  • OSV Database (282MB CVEs)    │ │   │
│                          │  │  • CVE Cache (.cve_cache/)      │ │   │
│                          │  └─────────────────────────────────┘ │   │
│                          └──────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 🔬 The 6-Phase Scanning Pipeline

The **`ScanOrchestrator`** coordinates all scanning phases in a precise order, ensuring comprehensive coverage with minimal false positives. Each scan progresses through these phases:

### Phase 1: SAST — Static Application Security Testing

The SAST phase employs multiple scanners working in parallel to detect code-level vulnerabilities:

#### OWASP Top 10 Scanners (9 Dedicated Modules)

Each OWASP category has its own dedicated scanner with pattern-based detection rules:

| Scanner Module | OWASP Category | Detection Focus |
|---|---|---|
| `injection.py` | A03:2021 — Injection | SQL injection, command injection, LDAP injection, XPath injection, expression language injection |
| `crypto_failures.py` | A02:2021 — Cryptographic Failures | Weak hashing (MD5, SHA1, DES, RC4), hardcoded keys, insecure random, weak TLS configs |
| `access_control.py` | A01:2021 — Broken Access Control | Missing auth decorators, IDOR patterns, path traversal, privilege escalation |
| `auth_failures.py` | A07:2021 — Identification & Auth Failures | Weak password policies, session fixation, credential exposure, missing MFA |
| `security_misconfiguration.py` | A05:2021 — Security Misconfiguration | Debug mode enabled, default credentials, permissive CORS, verbose error messages |
| `insecure_design.py` | A04:2021 — Insecure Design | Race conditions, missing rate limiting, unvalidated redirects, business logic flaws |
| `data_integrity.py` | A08:2021 — Software & Data Integrity Failures | Insecure deserialization (pickle, yaml.load), unsigned JWTs, missing integrity checks |
| `logging_failures.py` | A09:2021 — Security Logging & Monitoring Failures | Sensitive data in logs, missing audit trails, password/token exposure in log statements |
| `ssrf.py` | A10:2021 — Server-Side Request Forgery | Unvalidated URL inputs, internal network access, cloud metadata endpoint access |

#### Language-Specific SAST Scanners

| Scanner | Languages | Patterns |
|---|---|---|
| `python_scanner.py` | Python | Flask, Django, FastAPI-specific vulnerabilities, `eval()`, `exec()`, `pickle.loads()`, f-string SQL injection |
| `js_scanner.py` | JavaScript/TypeScript | `innerHTML`, `document.write()`, `eval()`, prototype pollution, DOM-based XSS |

#### Comprehensive Scanner

The **`comprehensive_scanner.py`** runs cross-language pattern matching covering:
- **Injection patterns** — SQL, command, XSS across Python, JS, Java, PHP, Ruby, Go
- **Cryptographic weaknesses** — weak algorithms, hardcoded secrets, insecure random
- **Authentication failures** — missing auth checks, weak session handling
- **Configuration issues** — debug modes, verbose errors, permissive policies

#### Semgrep

`semgrep_scanner.py` runs the Semgrep CLI once per project using `p/owasp-top-ten` by default, then normalizes its JSON findings into OWASPGuard's finding format. Set `OWASPGUARD_SEMGREP_CONFIG` to choose another Semgrep ruleset or local config. The ruleset is fetched from the public Semgrep registry; metrics are disabled and source scanning stays on the machine running OWASPGuard.

When GNN is enabled, a code finding is suppressed only when it is on the same file and a line in the GNN-reconstructed taint path, matches by CWE or canonical vulnerability type, and has a below-threshold sink assessment. Suppressed findings are retained in the GNN report for review. A missing GNN match is not proof of a false positive, so unmatched findings, non-code findings, and findings in unsupported languages are kept.

### Phase 2: SCA — Software Composition Analysis

The SCA phase identifies vulnerabilities in third-party dependencies:

```
Dependency Files Parsed:
├── requirements.txt        (Python/pip)
├── Pipfile / Pipfile.lock  (Python/pipenv)
├── package.json            (JavaScript/npm)
├── package-lock.json       (JavaScript/npm)
├── pom.xml                 (Java/Maven)
└── build.gradle            (Java/Gradle)
```

#### OSV Database Integration

- **Database size**: ~282MB SQLite database (`osv.db`)
- **Data sources**: Google OSV (Open Source Vulnerabilities)
- **Ecosystems covered**: PyPI, npm, Maven
- **Auto-download**: Database auto-populates on first use
- **Update frequency**: Weekly checks with configurable `max_age_days=7`
- **Version matching**: Semantic version range matching using `introduced`/`fixed` events

#### CVE Fetcher (Online)

For real-time lookups beyond the local OSV database:
- **NVD API v2.0**: Fetches from `services.nvd.nist.gov/rest/json/cves/2.0`
- **GitHub Advisory API**: Searches `api.github.com/advisories`
- **Rate limiting**: 0.6s delay between requests (NVD allows 5 req/30s)
- **Caching**: MD5-keyed file cache in `.cve_cache/` directory
- **Deduplication**: CVE IDs deduplicated across NVD and GitHub sources

### Phase 3: Configuration & Secrets Scanning

#### Secrets Scanner

Detects hardcoded secrets, API keys, and credentials:

| Secret Type | Pattern Examples |
|---|---|
| AWS Keys | `AKIA[0-9A-Z]{16}`, 40-char secret keys |
| API Keys | Generic API key patterns (16+ chars) |
| JWT Secrets | Hardcoded JWT signing keys |
| Database URLs | `postgres://user:pass@host`, `mongodb://admin:password@host` |
| Private Keys | `-----BEGIN RSA PRIVATE KEY-----` |
| OAuth Tokens | GitHub (`ghp_`), Slack (`xoxb-`), Stripe (`sk_live_`) |
| Firebase/GCP | `AIzaSy` prefixed keys |

#### Environment Configuration Scanner

Scans `.env`, `.env.local`, `config.yaml`, `settings.py` and similar files for:
- Debug mode enabled in production
- Default/weak credentials
- Missing security headers configuration
- Permissive CORS policies
- Verbose error exposure settings

### Phase 4: Post-Processing & AI Verification

After all scanners complete, findings pass through multiple AI/ML layers:

1. **ML Classification** — LightGBM scores findings; CodeBERT may provide an additional classification signal
2. **Graph Analysis** — The GCN scores findings using code-property graphs containing AST, data-flow, return-flow, and call relationships
3. **Ollama AI Verification** — A local model reviews findings with structured prompts when configured
4. **False Positive Triage** — Feedback-trained graph scoring and AI verdicts help identify likely false positives
5. **Exploitability Analysis** — Optional AI-assisted context and impact analysis
6. **OWASP Categorization** — Findings are mapped to OWASP Top 10 categories
7. **Severity Scoring** — Findings receive severity scores using scanner and analysis signals

### Phase 5: CI/CD Pipeline Security

The **`CICDScanner`** analyzes CI/CD configuration files for security weaknesses:

#### Supported CI/CD Platforms

| Platform | Config Files Scanned |
|---|---|
| **GitHub Actions** | `.github/workflows/*.yml`, `.github/workflows/*.yaml` |
| **Jenkins** | `Jenkinsfile` |
| **GitLab CI** | `.gitlab-ci.yml` |
| **CircleCI** | `.circleci/config.yml` |

#### Detection Rules

| Issue Type | Severity | Description |
|---|---|---|
| Script Injection | **CRITICAL** | Dangerous context variables (`github.event.issue.title`, `github.event.pull_request.body`, etc.) used in `run:` steps — attacker-controlled input may execute arbitrary commands |
| Hardcoded Secrets | **CRITICAL** | Passwords, API keys, AWS credentials, and tokens hardcoded in pipeline configs |
| Privileged Workflow Risk | **CRITICAL** | `pull_request_target` with checkout of PR code may expose secrets to untrusted code |
| Unpinned Actions | **HIGH** | Actions referenced by branch (`@main`, `@master`) or old versions (`@v1`, `@v2`) instead of SHA-pinned references |
| Excessive Permissions | **HIGH** | Workflows using `write-all` permissions granting excessive GitHub token access |
| Shell Injection | **HIGH** | Jenkins `sh` commands using variable interpolation (`${...}`) |

#### Dangerous GitHub Actions Contexts Monitored

```
github.event.issue.title          github.event.issue.body
github.event.pull_request.title   github.event.pull_request.body
github.event.comment.body         github.event.review.body
github.event.head_commit.message  github.head_ref
```

### Phase 6: Infrastructure-as-Code (IaC) Scanning

The **`IaCScanner`** detects security misconfigurations in infrastructure definitions:

#### Supported IaC Formats

| Format | Files Scanned |
|---|---|
| **Docker** | `Dockerfile*`, `docker-compose*.yml`, `docker-compose*.yaml` |
| **Terraform** | `*.tf` (recursive) |
| **Kubernetes** | `*.yml`, `*.yaml` files containing `apiVersion:` and `kind:` |

#### Dockerfile Security Checks

| Check | Severity | Example Issue |
|---|---|---|
| Running as Root | **HIGH** | No `USER` instruction — container defaults to root |
| Unpinned Base Image | **MEDIUM** | `FROM python:latest` — non-deterministic builds |
| Secrets in ENV | **HIGH** | `ENV PASSWORD=secret123` — visible in image layers |
| Privileged Mode | **CRITICAL** | `--privileged` or `SYS_ADMIN` capability |
| Sensitive Ports | **MEDIUM** | Exposing ports 22, 3306, 5432, 6379, 27017, 11211 |
| Insecure ADD | **MEDIUM** | `ADD` with remote URLs — unverified content |
| Missing Healthcheck | **LOW** | No `HEALTHCHECK` — orchestrators can't detect failures |

#### Terraform Security Checks

| Check | Severity |
|---|---|
| Wildcard IAM Actions (`"*"`) | **HIGH** |
| Unencrypted Storage (`encrypted = false`) | **HIGH** |
| Public Access (`publicly_accessible = true`) | **CRITICAL** |
| Hardcoded Secrets | **CRITICAL** |
| Open Security Groups (`0.0.0.0/0`) | **HIGH** |

#### Kubernetes Security Checks

| Check | Severity |
|---|---|
| Privileged Pods | **CRITICAL** |
| Running as Root (`runAsUser: 0`) | **HIGH** |
| Host Network Namespace | **HIGH** |
| Host PID/IPC Sharing | **HIGH** |
| Missing Resource Limits | **MEDIUM** |

---

## 🤖 AI/ML Intelligence Layer

OWASPGuard's AI layer is the core differentiator — it transforms raw scanner output into high-signal, actionable security findings.

### 1. ML Vulnerability Classifier (LightGBM)

The **`VulnerabilityClassifier`** uses gradient-boosted decision trees for fast, accurate vulnerability classification.

#### Training Dataset

The **`MassiveTrainingDataGenerator`** produces **50,000+** labeled code examples using template-based combinatorial expansion:

| Category | Vulnerable Examples | Safe Examples | Templates |
|---|---|---|---|
| SQL Injection | ~6,000 | ~3,000 | 20 vulnerable + 10 safe patterns |
| Command Injection | ~6,000 | ~3,000 | 15 vulnerable + 8 safe patterns |
| Cross-Site Scripting (XSS) | ~6,000 | ~3,000 | 18 vulnerable + 12 safe patterns |
| Path Traversal | ~6,000 | ~3,000 | 14 vulnerable + 8 safe patterns |
| Hardcoded Secrets / Weak Crypto | ~6,000 | ~3,000 | 18 secret types + 6 weak / 7 strong hash algorithms |
| SSRF | ~6,000 | ~3,000 | 10 vulnerable + 8 safe patterns |
| Insecure Deserialization | ~5,500 | ~3,000 | 12 vulnerable + 8 safe patterns |
| Authentication Failures | ~5,500 | ~3,000 | 12 vulnerable + 9 safe patterns |
| Logging Failures | ~5,500 | ~3,000 | 11 vulnerable + 8 safe patterns |
| Safe Generic Code | — | ~5,000 | 40 clean code patterns × 125 variations |
| **Totals** | **~52,500** | **~28,000** | **50,000+ combined** |

#### Word Banks for Variation

Combinatorial expansion uses extensive word banks:
- **20** variable names (`user_input`, `data`, `payload`, `content`, ...)
- **20** user input sources (`request.args`, `request.form`, `req.body`, ...)
- **20** database tables and **20** column names
- **10** file paths, **10** directories, **7** URLs
- **18** secret types (AWS, Stripe, GitHub, Slack, Firebase, ...)
- **21** system commands, **8** sanitizer functions

#### Prediction Waterfall

The classifier uses a **3-tier fallback** strategy:

```
1. HuggingFace CodeBERT  →  If loaded and confident
       ↓ fallback
2. LightGBM Specialized  →  Per-vulnerability category models
       ↓ fallback
3. Rule-based Heuristics  →  Regex + keyword matching
```

### 2. Graph Neural Network

The GNN builds a **Code Property Graph** from supported Python and JavaScript source, connecting syntax-tree structure with data-flow, return-flow, and call relationships. A Graph Convolutional Network or deterministic fallback scores tainted source-to-sink paths.

For code-finding triage, a below-threshold GNN sink assessment suppresses a finding only when it is on the reconstructed taint path in the same file and matches by CWE or canonical vulnerability type. Suppressed findings remain in the GNN report's audit list. A missing match is not proof of a false positive, so unmatched findings, non-code findings, and findings in unsupported languages are retained. The model can also be retrained from labeled findings, including confirmed false-positive feedback and other available triage labels.

### 3. HuggingFace Transformer Models

The **`HfVulnerabilityClassifier`** wraps pre-trained code vulnerability detection models with a waterfall loading strategy:

| Priority | Model | Training Data | Best For |
|---|---|---|---|
| 1st | `mrm8488/codebert-base-finetuned-detect-insecure-code` | Python/JS insecure code | Primary: Python & JavaScript |
| 2nd | `mahdin70/unixcoder-code-vulnerability-detector` | Devign dataset (C/C++) | Fallback: Cross-language signal |
| 3rd | `mahdin70/codebert-devign-code-vulnerability-detector` | Devign dataset (C/C++) | Final fallback |

- **Max token length**: 512 tokens
- **Output**: Binary classification (vulnerable/safe) with probability score
- **Inference**: CPU by default, CUDA optional (`use_cuda=True`)
- If all models fail to load, the system gracefully falls through to LightGBM/heuristic

### 4. Ollama AI Verifier (phi3:mini)

The **`ollama_verifier`** performs **per-finding AI verification** — each vulnerability is individually analyzed by the phi3:mini LLM:

#### Verification Process

```
For each finding:
  1. Build structured prompt with:
     - File path and line number
     - Vulnerability type and OWASP category
     - Description and ML confidence
     - Code snippet with surrounding context (up to 2,500 chars)
  
  2. Ask phi3:mini to determine:
     - Verdict: TRUE_POSITIVE | FALSE_POSITIVE | UNCERTAIN
     - Confidence: 0.0 – 1.0
     - One-sentence reasoning
  
  3. Apply suppression rules:
     - FP with ≥80% confidence → auto-suppressed (include_in_report = False)
```

#### Configuration

| Parameter | Value |
|---|---|
| Model | `phi3:mini` (2.2 GB) |
| Temperature | 0.05 (near-deterministic) |
| Max tokens | 256 |
| Min ML confidence to verify | 0.30 (skip very-low scores) |
| Safety cap | 100 findings max per scan |
| FP suppression threshold | ≥ 0.80 AI confidence |

### 5. Exploitability Engine

The **`ExploitabilityEngine`** generates AI-driven exploit analysis for confirmed vulnerabilities:

#### Analysis Output

For each finding, the engine produces:
- **Exploit Scenario** — Step-by-step attack narrative
- **Proof-of-Concept Code** — Working exploit code snippets
- **Impact Assessment** — CIA (Confidentiality, Integrity, Availability) impact analysis
- **Attack Complexity** — Difficulty rating
- **Required Privileges** — Authentication level needed
- **CVSS-aligned Scoring** — Based on exploitability factors

#### Knowledge Base Templates

The engine maintains exploit templates for common vulnerability types as knowledge-base hints, then uses LLM (Ollama) to generate **context-specific** exploits that account for the actual code patterns, frameworks, and data flows present in the scanned code.

### 6. AI Security Council (Advanced)

The **`ai-sast-platform`** module implements a **5-agent adversarial debate system** for ambiguous findings — findings where ML confidence falls in the uncertain range:

#### The Debate Process

```
Phase 1 — Advocates (Parallel Execution)
├── FP Advocate  (Mistral 7B)        → Argues the finding IS a false positive
└── TP Advocate  (DeepSeek Coder 7B) → Argues the finding IS a true positive

Phase 2 — Rebuttals (Sequential)
├── FP Rebuttal  (Phi-3 Mini)        → Challenges the TP argument
└── TP Rebuttal  (Phi-3 Mini)        → Challenges the FP argument

Phase 3 — Judge
└── Judge         (StarCoder2 7B)    → Final verdict with reasoning,
                                        severity assessment, exploit
                                        example, and secure fix
```

#### Council Output per Finding

| Field | Description |
|---|---|
| `verdict` | `TRUE_POSITIVE`, `FALSE_POSITIVE`, or `UNCERTAIN` |
| `council_confidence` | 0.0 – 1.0 confidence in the verdict |
| `severity` | Adjusted severity level |
| `include_in_report` | Whether to show in final report |
| `exploit_example` | Judge-provided exploit scenario |
| `secure_fix` | Judge-provided remediation code |
| `judge_reasoning` | Full reasoning for the verdict |
| `fp_argument` | False positive advocate's argument |
| `tp_argument` | True positive advocate's argument |
| `fp_rebuttal` | Rebuttal to TP advocate |
| `tp_rebuttal` | Rebuttal to FP advocate |

#### Models Required

```bash
ollama pull mistral:7b           # FP Advocate
ollama pull deepseek-coder:7b    # TP Advocate
ollama pull phi3:mini             # Rebuttals (both sides)
ollama pull starcoder2:7b         # Judge
```

---

## 🔒 OWASP Top 10 Coverage

OWASPGuard provides dedicated scanning coverage for **9 out of 10** OWASP Top 10:2021 categories:

| # | OWASP Category | Scanner Module | Detection Method |
|---|---|---|---|
| A01 | Broken Access Control | `access_control.py` | Missing auth decorators, IDOR, path traversal, privilege escalation patterns |
| A02 | Cryptographic Failures | `crypto_failures.py` | Weak hashing (MD5/SHA1/DES/RC4), hardcoded keys, insecure random, missing encryption |
| A03 | Injection | `injection.py` | SQL, command, LDAP, XPath, expression language injection via taint analysis |
| A04 | Insecure Design | `insecure_design.py` | Race conditions, missing rate limiting, unvalidated redirects, business logic |
| A05 | Security Misconfiguration | `security_misconfiguration.py` + CI/CD + IaC scanners | Debug mode, default creds, permissive CORS, container misconfigs |
| A07 | Identification & Auth Failures | `auth_failures.py` | Weak passwords, session fixation, credential exposure, JWT bypass |
| A08 | Software & Data Integrity Failures | `data_integrity.py` | `pickle.loads()`, `yaml.load()`, unsigned JWTs, missing checksums |
| A09 | Logging & Monitoring Failures | `logging_failures.py` | Sensitive data in logs, missing audit trails, password/token logging |
| A10 | Server-Side Request Forgery | `ssrf.py` | Unvalidated URLs, internal network access, cloud metadata endpoints |

---

## 🖥 Frontend Dashboard

The frontend is built with **React 18** + **Vite** and features a modern dark-themed design:

### Pages & Components

| Component | Description |
|---|---|
| `LandingPage.jsx` | Public landing page with feature showcase and authentication CTAs |
| `App.jsx` | Main dashboard with sidebar navigation and summary cards |
| `AnalyticsPage.jsx` | Security trend charts, vulnerability distribution, scan history analytics |
| `RepositoriesPage.jsx` | Repository management — add, configure scan intervals, trigger scans |
| `ScansPage.jsx` | Scan history with severity breakdowns (CRITICAL/HIGH/MEDIUM/LOW) |
| `VulnerabilityDetailPage.jsx` | Individual vulnerability deep-dive with code context, AI verdict, remediation |
| `VulnerabilityModal.jsx` | Detailed vulnerability modal with exploit analysis and fix guidance |
| `SettingsPage.jsx` | User profile, theme, notification, and integration settings |
| `MemberManagement.jsx` | Admin-only team member management with role assignment |
| `LoginPage.jsx` | Authentication with JWT login/signup |

### Frontend Tech Stack

| Technology | Purpose |
|---|---|
| React 18 | UI framework |
| Vite 5 | Build tool & dev server |
| React Router 6 | Client-side routing |
| Recharts | Data visualization charts |
| Axios | HTTP client for API communication |
| GSAP | Smooth animations |
| AOS | Scroll-triggered animations |

---

## 📡 API Reference

The FastAPI backend exposes RESTful endpoints:

### Authentication

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/signup` | Create account (returns JWT) |
| `POST` | `/api/login` | Authenticate (returns JWT) |
| `GET`  | `/api/me` | Get current user profile |

### Scanning

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scan` | Trigger a security scan (GitHub URL or local path) |
| `GET`  | `/api/scans` | List all scans with severity breakdowns |
| `GET`  | `/api/scans/{scan_id}` | Get scan details and findings |

### Vulnerabilities

| Method | Endpoint | Description |
|---|---|---|
| `GET`    | `/api/vulnerabilities` | List all vulnerabilities (filtered, paginated) |
| `GET`    | `/api/vulnerabilities/{id}` | Get vulnerability detail with AI analysis |
| `PATCH`  | `/api/vulnerabilities/{id}/status` | Update status (OPEN/FIXED/IGNORED) |

### Repositories

| Method | Endpoint | Description |
|---|---|---|
| `GET`    | `/api/repositories` | List monitored repositories |
| `POST`   | `/api/repositories` | Add a repository |
| `DELETE` | `/api/repositories/{id}` | Remove a repository |

### Reports & Analytics

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/stats` | Dashboard summary statistics |
| `GET` | `/api/analytics` | Trend data and severity distribution |
| `GET` | `/api/report/pdf` | Generate PDF security report |

### Administration

| Method | Endpoint | Description |
|---|---|---|
| `GET`   | `/api/admin/users` | List all users (admin only) |
| `PATCH` | `/api/admin/users/{id}/role` | Change user role (admin only) |

### Security

- **Authentication**: JWT Bearer tokens (HS256)
- **Password hashing**: Argon2id via `argon2-cffi`
- **Token lifetime**: 24 hours (1440 minutes, configurable via `JWT_EXPIRE_MINUTES`)
- **Role-based access**: `ADMIN`, `DEVELOPER`, `VIEWER`
- **False positive filter**: Findings with FP confidence ≥ 79% are excluded from API responses

---

## 🗄 Database Architecture

OWASPGuard uses SQLAlchemy ORM with SQLite (dev) / PostgreSQL (production):

### Entity Relationship

```
┌──────────┐       ┌──────────┐       ┌──────────────────┐
│   User   │       │   Scan   │◀─────▶│     Finding      │
│          │       │          │  M:N   │                  │
│ id       │       │ id       │(scan_  │ id               │
│ username │       │ repo_id  │findings│ repo_id          │
│ email    │       │ status   │ table) │ file_path        │
│ password │       │ scan_meta│       │ line_number      │
│ role     │       │ total_   │       │ vuln_type        │
│ (ADMIN/  │       │  vulns   │       │ severity         │
│  DEV/    │       └──────────┘       │ severity_score   │
│  VIEWER) │                          │ status (OPEN/    │
└──────────┘                          │  FIXED/IGNORED)  │
     │                                │ ml_confidence    │
     │                                │ ai_verdict       │
     │                                │ ai_confidence    │
     │                                │ ai_reasoning     │
     │                                │ exploit_analysis │
     │         ┌─────────────────┐    │ remediation      │
     └────────▶│ VulnerabilityEvent│◀──┤ package (SCA)    │
               │                 │    │ cve_id (SCA)     │
               │ id              │    └──────────────────┘
               │ finding_id      │
               │ event_type      │    ┌──────────────────┐
               │ user_id         │    │   Repository     │
               │ timestamp       │    │                  │
               │ notes           │    │ id               │
               │ (DETECTED/      │    │ name             │
               │  REDETECTED/    │    │ url              │
               │  FIXED/         │    │ platform         │
               │  IGNORED/       │    │ github_token     │
               │  AUTO_IGNORED)  │    │ scan_interval    │
               └─────────────────┘    │ last_scan        │
                                      └──────────────────┘
```

### Auto-Migration

OWASPGuard includes an **automatic schema migration** system (`_migrate_missing_columns`) that:
- Inspects existing SQLite tables using `SQLAlchemy Inspector`
- Detects columns present in ORM models but missing from the database
- Issues `ALTER TABLE ADD COLUMN` statements automatically
- Supports default values for new columns
- Runs on every application startup

---

## 🚀 Quick Start

### Prerequisites

- **Python 3.11+**
- **Node.js 18+** (for frontend)
- **Ollama** (for AI verification — optional but recommended)

### 1. Clone and Install

```bash
git clone https://github.com/ADIR360/OWASPGuard.git
cd OWASPGuard

# Backend dependencies
pip install -r OWASPGuard/requirements.txt

# Frontend dependencies
cd OWASPGuard/frontend
npm install
cd ../..
```

### 2. Set Up Ollama (Recommended)

```bash
# Install Ollama from https://ollama.com
# Pull the verification model
ollama pull phi3:mini

# For AI Security Council (optional — advanced):
ollama pull mistral:7b
ollama pull deepseek-coder:7b
ollama pull starcoder2:7b
```

### 3. Configure Environment

```bash
# Optional environment variables
export JWT_SECRET_KEY="your-production-secret-key"
export JWT_EXPIRE_MINUTES="1440"
export DATABASE_URL="sqlite:///OWASPGuard/api/owaspguard.db"
```

### 4. Start the Platform

```bash
# Build frontend
cd OWASPGuard/frontend && npm run build && cd ../..

# Start the API server
uvicorn OWASPGuard.api.server:app --host 0.0.0.0 --port 8000
```

The platform will be available at `http://localhost:8000`

### 5. Run Your First Scan

```bash
# Using the API
curl -X POST http://localhost:8000/api/scan \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://github.com/owner/repo"}'
```

Or use the **Dashboard UI** → Repositories → Add Repository → Scan

---

## 🐳 Deployment

### Docker

```bash
# Build
docker build -t owaspguard .

# Run
docker run -p 8000:8000 \
  -e JWT_SECRET_KEY="your-secret" \
  -e PORT=8000 \
  owaspguard
```

The Dockerfile uses a **multi-stage build**:
1. **Stage 1** (`node:22-alpine`): Builds the React frontend
2. **Stage 2** (`python:3.11-slim`): Installs Python dependencies, copies backend + built frontend

### Cloud Deployment

OWASPGuard is designed for deployment on platforms like **Render**, **Railway**, or **AWS ECS**:

```bash
# Render uses PORT env variable
CMD ["sh", "-c", "uvicorn OWASPGuard.api.server:app --host 0.0.0.0 --port ${PORT:-8000}"]
```

---

## 📁 Project Structure

```
OWASPGuard/
├── README.md
├── Dockerfile
│
├── OWASPGuard/                          # Main application
│   ├── requirements.txt                 # Python dependencies
│   │
│   ├── api/                             # FastAPI backend
│   │   ├── server.py                    # API endpoints & auto-scan worker
│   │   ├── auth.py                      # JWT auth + Argon2id hashing
│   │   └── db.py                        # SQLAlchemy models & migration
│   │
│   ├── core/                            # Core intelligence engine
│   │   ├── orchestrator.py              # 6-phase scan orchestrator
│   │   ├── ml_classifier.py             # LightGBM ML classifier
│   │   ├── hf_vuln_classifier.py        # HuggingFace CodeBERT wrapper
│   │   ├── ollama_verifier.py           # Per-finding AI verification
│   │   ├── exploitability_engine.py     # AI exploit generation
│   │   ├── training_data_generator.py   # 50K+ training data generator
│   │   └── cve_fetcher.py              # NVD + GitHub Advisory fetcher
│   │
│   ├── scanners/                        # All scanning modules
│   │   ├── comprehensive_scanner.py     # Cross-language pattern scanner
│   │   ├── semgrep_scanner.py           # Semgrep rule runner and finding adapter
│   │   ├── cicd_scanner.py              # CI/CD pipeline scanner
│   │   ├── iac_scanner.py               # Infrastructure-as-Code scanner
│   │   │
│   │   ├── owasp/                       # OWASP Top 10 scanners (9 modules)
│   │   │   ├── injection.py             # A03: Injection
│   │   │   ├── crypto_failures.py       # A02: Cryptographic Failures
│   │   │   ├── access_control.py        # A01: Broken Access Control
│   │   │   ├── auth_failures.py         # A07: Authentication Failures
│   │   │   ├── security_misconfiguration.py  # A05: Security Misconfig
│   │   │   ├── insecure_design.py       # A04: Insecure Design
│   │   │   ├── data_integrity.py        # A08: Data Integrity Failures
│   │   │   ├── logging_failures.py      # A09: Logging Failures
│   │   │   └── ssrf.py                  # A10: SSRF
│   │   │
│   │   ├── sast/                        # Language-specific SAST
│   │   │   ├── python_scanner.py        # Python vulnerability patterns
│   │   │   └── js_scanner.py            # JavaScript vulnerability patterns
│   │   │
│   │   ├── sca/                         # Software Composition Analysis
│   │   │   ├── osv_database.py          # OSV vulnerability database
│   │   │   ├── dependency_parser.py     # Dependency file parsers
│   │   │   ├── cve_matcher.py           # CVE matching engine
│   │   │   ├── version_matcher.py       # Semantic version comparator
│   │   │   ├── osv.db                   # Local OSV database (~282MB)
│   │   │   └── local_cve_db.json        # Fallback CVE data
│   │   │
│   │   └── config_scan/                 # Configuration scanners
│   │       ├── env_scanner.py           # Environment file scanner
│   │       └── secrets_scanner.py       # Secrets & credential scanner
│   │
│   ├── reporting/
│   │   └── pdf_report.py               # ReportLab PDF generation
│   │
│   └── frontend/                        # React dashboard
│       ├── package.json
│       └── src/
│           ├── App.jsx                  # Main dashboard + routing
│           ├── App.css                  # Global styles (dark theme)
│           ├── api.js                   # Axios API client
│           └── components/
│               ├── LandingPage.jsx      # Public landing page
│               ├── LoginPage.jsx        # Authentication
│               ├── AnalyticsPage.jsx    # Security analytics
│               ├── RepositoriesPage.jsx # Repository management
│               ├── ScansPage.jsx        # Scan history
│               ├── VulnerabilityDetailPage.jsx  # Vuln deep-dive
│               ├── VulnerabilityModal.jsx       # Vuln modal
│               ├── SettingsPage.jsx     # User settings
│               ├── MemberManagement.jsx # Admin user management
│               ├── Sidebar.jsx          # Navigation sidebar
│               ├── SummaryCards.jsx      # Dashboard summary
│               ├── AnalyticsPanel.jsx   # Analytics widgets
│               ├── ViolationsPanel.jsx  # Violations list
│               ├── DetailPanel.jsx      # Detail sidebar
│               └── AuthContext.jsx      # Auth state management
│
└── ai-sast-platform/                    # Advanced AI SAST module
    ├── pipeline.py                      # Fetch → SAST → ML → Council → Persist
    └── council/
        ├── debate.py                    # 5-agent adversarial debate
        └── prompts.py                   # LLM prompt templates
```

---

## 🛠 Tech Stack

### Backend

| Technology | Version | Purpose |
|---|---|---|
| Python | 3.11+ | Core runtime |
| FastAPI | ≥ 0.115 | REST API framework |
| Uvicorn | ≥ 0.30 | ASGI server |
| SQLAlchemy | — | ORM + database |
| LightGBM | — | Gradient-boosted ML classifier |
| scikit-learn | — | ML utilities + feature engineering |
| Transformers | ≥ 4.46 | HuggingFace model loading |
| PyTorch | ≥ 2.3 | Deep learning inference |
| Ollama | — | Local LLM inference (phi3:mini) |
| ReportLab | ≥ 4.0.7 | PDF report generation |
| python-jose | — | JWT encoding/decoding |
| Argon2-cffi | — | Password hashing |
| GitPython | ≥ 3.1 | Repository cloning |
| BeautifulSoup4 | ≥ 4.12 | HTML parsing |
| Requests | — | HTTP client |
| PyYAML | ≥ 6.0 | YAML config parsing |
| PySide6 | ≥ 6.5 | Desktop GUI (optional) |

### Frontend

| Technology | Version | Purpose |
|---|---|---|
| React | 18.2 | UI framework |
| Vite | 5.0 | Build tool |
| React Router | 6.28 | Routing |
| Recharts | 2.12 | Data visualization |
| Axios | 1.7.9 | HTTP client |
| GSAP | 3.12 | Animations |
| AOS | 2.3.4 | Scroll animations |
| Sass | — | CSS preprocessing |

---

## 🤝 Contributing

Contributions are welcome! Here's how to get started:

1. **Fork** the repository
2. **Create** a feature branch: `git checkout -b feature/amazing-feature`
3. **Install** pre-commit hooks and dependencies
4. **Make** your changes
5. **Test** with `pytest`
6. **Submit** a Pull Request

### Areas for Contribution

- **New language scanners** — Add support for Go, Rust, C#, PHP
- **Additional OWASP rules** — Expand detection patterns for existing categories
- **ML model improvements** — Larger training datasets, new model architectures
- **CI/CD platform support** — Azure DevOps, AWS CodePipeline
- **IaC support** — Ansible, Pulumi, AWS CDK
- **Reporting formats** — SARIF, SBOM (CycloneDX/SPDX)

---

<div align="center">

### Built with ❤️ for the Security Community

**OWASPGuard** — Making AI-powered application security accessible to every developer.

[⬆ Back to Top](#️-owaspguard)

</div>

