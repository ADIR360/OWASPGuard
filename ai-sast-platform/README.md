# AI-Driven SAST Platform

> Continuous security scanning with multi-scanner SAST, ML vulnerability classification, and an AI Security Council debate system.

## Quick Start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Configure environment
cp .env.example .env
# Edit .env with your GITHUB_TOKEN, etc.

# 3. Initialize the database
python main.py initdb

# 4. Pull Ollama models (for AI Security Council)
ollama serve &         # start Ollama daemon in background
python main.py setup   # pulls mistral:7b, deepseek-coder:7b, phi3:mini, starcoder2:7b

# 5. Start the API server
python main.py serve

# API is now at http://localhost:8001
# Docs at     http://localhost:8001/docs
```

## Scan a Repository

```bash
# Via CLI (blocking)
python main.py scan owner/repo --platform github

# Via API (non-blocking, uses scheduler)
curl -X POST http://localhost:8001/api/repos \
  -H "Content-Type: application/json" \
  -d '{"name": "owner/repo", "platform": "github"}'

# Then trigger a scan:
curl -X POST http://localhost:8001/api/repos/1/scan
```

## Update Threat Intelligence

```bash
# Fetch CVEs from last 7 days + update CWE mapping
python main.py intel --days 7
```

## Architecture

```
Repository (GitHub/GitLab)
    → Repository Fetcher
    → Static Analysis (Semgrep + Bandit)
    → Deduplication Engine
    → Context Expansion (±5 lines)
    → ML Classifier (LightGBM + CodeBERT)
      ├── conf > 0.90 → TRUE_POSITIVE  (auto, skip council)
      ├── conf < 0.15 → FALSE_POSITIVE (auto, skip council)
      └── 0.15–0.90  → AI Security Council
          ├── FP Advocate  (Mistral 7B)
          ├── TP Advocate  (DeepSeek Coder 7B)
          ├── FP Rebuttal  (Phi-3 Mini)
          ├── TP Rebuttal  (Phi-3 Mini)
          └── Judge        (StarCoder2 7B)
    → Final Vulnerability DB
    → Dashboard + Reports (http://localhost:8001)
```

## Project Structure

```
ai-sast-platform/
├── main.py           ← CLI entry point
├── pipeline.py       ← main scan pipeline orchestrator
├── requirements.txt
├── fetcher/
│   ├── github_fetcher.py
│   ├── gitlab_fetcher.py
│   └── scheduler.py
├── scanners/
│   ├── semgrep_runner.py
│   ├── bandit_runner.py
│   ├── normalizer.py
│   ├── deduplicator.py
│   └── context_expander.py
├── ml/
│   └── classifier.py
├── council/
│   ├── debate.py
│   └── prompts.py
├── intel/
│   ├── nvd_fetcher.py
│   └── cwe_parser.py
├── api/
│   └── server.py
└── db/
    └── models.py
```

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Health check |
| POST | `/api/repos` | Register a repository |
| GET | `/api/repos` | List repositories |
| POST | `/api/repos/{id}/scan` | Trigger manual scan |
| GET | `/api/scans` | List recent scans |
| GET | `/api/scans/{id}` | Scan details |
| GET | `/api/scans/{id}/findings` | Paginated findings |
| GET | `/api/stats` | Dashboard metrics |

## Scheduler

- **02:00 UTC** — Automatic scan of all active repositories  
- **03:00 UTC** — NVD CVE + CWE threat intelligence update
