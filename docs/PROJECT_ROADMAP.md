# PHANTOM — Project Roadmap & Progress Tracker

This document tracks all 6 functional modules and supporting phases, showing dependencies, current statuses, and completion metrics.

---

## Roadmap Overview

| Module / Milestone | Focus Area | Status | Planned Timeline |
|---|---|:---:|---|
| **Phase 0: Environment & Architecture** | Project skeleton, virtual environment, Git, documentation suite | 🟢 Complete | Days 1–2 |
| **Module 01: RECON** | IP subnet math, TCP handshakes, Python socket scanner, host discovery | 🟢 Complete | Days 3–5 |
| **Module 02: FINGERPRINT** | Banner grabbing, protocol probes (HTTP/SSH), Nmap wrapper & XML parser | 🟢 Core Complete | Days 6–7 |
| **Module 03: VULNINTEL** | NIST NVD API client, rate limiting, SQLite caching, version matching | 🟢 Complete | Days 8–9 |
| **Module 04: RISK ENGINE** | Quantitative risk algorithm (CVSS + exposure + asset weight), explainability | 🟢 Complete | Day 10 |
| **Module 05: ATTACK MAP** | FastAPI backend endpoints, React / Tailwind dashboard, Cytoscape graph | 🟡 In Progress | Days 11–14 |
| **Module 06: DOSSIER** | Automated PDF reporting engine with remediation advice | 🟢 Complete | Day 13 |
| **Phase 7: Hardening & Testing** | Unit tests (`pytest`), security input sanitization, edge cases | ⚪ Pending | Days 46–50 |
| **Phase 8: DevSecOps & Portfolio** | Docker container, GitHub Actions CI/CD, polished README, demo video | ⚪ Pending | Days 51–55 |

---

## Detailed Milestone Checklist

### Phase 0: Environment & Architecture
- [x] Inspect local Windows environment (Python 3.13.5, Git 2.55.0).
- [x] Create project workspace at `scratch/phantom`.
- [x] Configure `.venv` virtual environment.
- [x] Configure `.gitignore` and initialize Git repository.
- [x] Create documentation & tracking suite (`SESSION_TRACKER`, `LEARNING_LOG`, `PROJECT_ROADMAP`, `ISSUE_LOG`, `ARCHITECTURE`).
- [ ] Make initial commit (`feat: initialize project skeleton and tracking suite`).

### Module 01: RECON (Asset Discovery)
- [x] Socket basics & TCP 3-way handshake deep dive.
- [x] Single-port TCP connect scanner on localhost loopback.
- [x] Multi-port list scanning and timeout/error handling (`prober.py`).
- [x] Automated unit tests (`pytest`) for `prober.py`.
- [x] Scope allowlisting and security guardrails (`phantom/core/scope.py`).
- [x] CIDR subnet parsing and IP validation (`expand_targets`).
- [x] Concurrency / multithreaded scanning (`ThreadPoolExecutor`, 9.5x speedup).
- [x] Structured scan results & CLI runner for RECON (`HostScanResult`, `recon/cli.py`).

### Module 02: FINGERPRINT (Service Intelligence)
- [x] Banner grabbing (`grab_banner`) with scope guardrails.
- [x] Regex service/version extraction (`identify_service`) + well-known port fallback.
- [x] Unit tests including live local `HTTPServer` fingerprinting.
- [x] Chaining RECON + FINGERPRINT pipeline (`phantom/core/pipeline.py`) & confidence scoring.

### Module 03: VULNINTEL (Vulnerability Intelligence)
- [x] NIST NVD REST API v2.0 client (`nvd_client.py`) & mocked unit tests.
- [x] Local SQLite caching (`NVDCache`, `3.318s` ➔ `0.003s`) to prevent NVD rate-limiting.
- [x] Chaining `VULNINTEL` into `assess_host()` pipeline (`phantom/core/pipeline.py`).

### Module 04: RISK ENGINE (Risk Prioritization)
- [x] Explainable contextual risk scoring (`scorer.py`, `infer_exposure`, `prioritize_assessment`).
- [x] Integrated into `assess_host()` pipeline & unit tested (`test_risk.py`).

### Module 05: ATTACK MAP (Exposure Visualization)
- [x] `NetworkX` directed attack graph builder & Cytoscape JSON export (`attackmap/graph.py`).
- [x] FastAPI REST backend (`/api/scan`, `/api/health`) with Pydantic & CORS (`phantom/api/app.py`).
- [x] React + Vite + Tailwind CSS + Cytoscape.js frontend scaffold (`frontend/`).
- [ ] Interactive Scan Launcher, Findings Table, Attack Map & PDF download UI.

### Module 06: DOSSIER (Security Reporting)
- [x] Markdown & PDF dossier generator (`phantom/modules/dossier/reporter.py`).
- [x] FastAPI `POST /api/report` PDF download endpoint & unit tests (`test_dossier.py`).
