# PHANTOM — Attack Surface Intelligence and Vulnerability Assessment Platform

[![PHANTOM CI](https://github.com/inigar23/phantom/actions/workflows/ci.yml/badge.svg)](https://github.com/inigar23/phantom/actions/workflows/ci.yml)

> **Tagline:** Discover. Analyze. Investigate. Secure.  
> **Author:** Ragini V S (Computer and Communication Engineering, Amrita School of Engineering)  
> **Mentor:** Antigravity (AI Technical Mentor & Software Architect)

---

## 1. Executive Overview

**PHANTOM** is a modular, defense-oriented cybersecurity platform designed to help security engineers and Security Operations Center (SOC) analysts discover exposed network assets, identify running services, map known vulnerabilities (CVEs), prioritize security risks using contextual scoring, visualize network exposure, and generate actionable technical and executive reports.

Unlike automated black-box scripts, PHANTOM is engineered from first principles:
- **Module 01: RECON** — Asset & port discovery built on pure Python sockets, transitioning to structured Nmap probing.
- **Module 02: FINGERPRINT** — Protocol analysis, banner grabbing, and service identification.
- **Module 03: VULNINTEL** — NIST National Vulnerability Database (NVD) REST API integration with local caching and version matching.
- **Module 04: RISK ENGINE** — Contextual, explainable risk prioritization balancing CVSS metrics, exposure vectors, and asset criticality.
- **Module 05: ATTACK MAP** — Graph-theoretic network topology and vulnerability mapping using Cytoscape.js.
- **Module 06: DOSSIER** — Automated executive and remediation report generation in PDF format.

---

## 2. Architecture & Design Principles

1. **Modular Separation of Concerns:** Each module operates independently with well-defined data models.
2. **Defensive by Design:** Built-in scan scope allowlisting, rate limiting, and input sanitization to ensure testing is strictly authorized.
3. **Reproducibility:** Strict virtual environment dependency pinning and containerized execution.

---

## 3. Technology Stack

- **Core Language:** Python 3.13+
- **Reconnaissance Engine:** Python Sockets, Nmap
- **Backend API:** FastAPI
- **Frontend Dashboard:** React, Tailwind CSS
- **Network Visualization:** Cytoscape.js / NetworkX
- **Testing:** Pytest
- **DevSecOps:** Docker, GitHub Actions CI

---

## 4. Project Structure

```text
phantom/
│
├── docs/                      # Architectural & progress documentation
│   ├── ARCHITECTURE.md        # System design & data flow specifications
│   ├── ISSUE_LOG.md           # Debugging journal and error recovery
│   ├── LEARNING_LOG.md        # Conceptual notes & practical takeaways
│   ├── PROJECT_ROADMAP.md     # Milestone tracking & feature statuses
│   └── SESSION_TRACKER.md     # Daily 60-minute session records
│
├── phantom/                   # Core application package
│   ├── core/                  # Shared utilities, logging, validation
│   └── modules/               # The 6 PHANTOM security engines
│       ├── recon/
│       ├── fingerprint/
│       ├── vulnintel/
│       ├── risk/
│       ├── attackmap/
│       └── dossier/
│
├── tests/                     # Automated test suite
│   └── unit/                  # Unit tests for core functions
│
├── .gitignore                 # Environment and artifact exclusions
├── README.md                  # Project overview
└── requirements.txt           # Production and development dependencies
```

---

## 5. Development Status

* **Status:** Completed (v0.1.0 — All 6 modules, FastAPI + React dashboard, Docker, and GitHub Actions CI live).

---

## 6. Quick Start

### Option A: Docker (1 Command)
```bash
docker compose up --build
```
Open **`http://localhost:5173`** in your browser.

### Option B: Local Development
```powershell
# Terminal 1 — Backend API (:8001)
.\.venv\Scripts\python.exe -m uvicorn phantom.api.app:app --port 8001 --reload

# Terminal 2 — React Dashboard (:5173)
cd frontend; npm run dev
```

Run automated tests:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 7. Measured Evaluation & Honest Limitations

* **Automated Test Suite:** 36/36 Pytest unit tests passing (covering socket probing, CIDR/scope guardrails, banner fingerprinting, NVD API mocking & SQLite caching, risk scoring, Attack Map graph export, FastAPI endpoints, and PDF generation).
* **Concurrency Speedup:** Multithreaded TCP port probing (`ThreadPoolExecutor`, 20 workers) reduced a 10-port local scan from **5.16s to 0.54s** (~9.5× faster).
* **NVD Cache Speedup:** Local SQLite caching (`NVDCache`) reduced repeat CVE lookups from **3.318s to 0.003s** (~1,100× faster) and prevents NIST rate-limiting.
* **Limitations:**
  * Software version matches from NIST NVD are **potential** vulnerabilities, not proof of exploitability (vendor backports or disabled features may mitigate them).
  * Services that do not return a banner on connect/HTTP `HEAD` fall back to well-known port hints with `"confidence": "low"`.
  * Target scope guardrails block public IP scanning by default; only authorized local/private targets are permitted.
