# PHANTOM — Learning Log

A persistent record of cybersecurity concepts, software engineering principles, challenges, and mastery checkpoints throughout the PHANTOM journey.

---

## Entry 01 — 2026-11-24: Virtual Environments & Dependency Isolation

### 1. Concepts Learned
* **Dependency Hell & Diamond Dependency Problem:**
  * When two libraries require conflicting versions of a shared sub-dependency (e.g., Library A needs `urllib3 >= 2.0`, while Library B needs `urllib3 == 1.26`).
  * Python can only load one version of any package into memory per process. Installing packages globally across projects causes collisions and silent runtime failures.
* **Virtual Environment (`venv`) Architecture:**
  * A lightweight, isolated environment directory containing its own Python binary/symlink and separate `site-packages` directory.
  * Allows project-specific library management without modifying system-wide Python.
* **Git Hygiene in Security Projects:**
  * Why `.venv/` is excluded in `.gitignore`: It contains platform-specific compiled binaries and thousands of third-party files. Sharing it causes cross-platform breakage and bloat.
  * We commit `requirements.txt` instead, ensuring deterministic, reproducible builds.

### 2. Practical Exercises Completed
* Initialized an isolated environment with `python -m venv .venv`.
* Validated the isolated binary path (`.venv\Scripts\python.exe`).
* Configured `.gitignore` with standard Python, OS, test, and environment patterns.
* Initialized the local Git repository and audited untracked files via `git status`.

### 3. What I Can Now Explain Independently
* Why installing Python packages globally is dangerous for production systems and college projects.
* What a virtual environment physically consists of on disk.
* Why `.gitignore` is crucial for repository hygiene and security (preventing accidental secret leaks like `.env`).

---

## Entry 02 — 2026-11-25: Ports, TCP 3-Way Handshake & Socket Probing

### 1. Concepts Learned
* **IP Addresses vs. Ports:** An IP identifies the host machine; a port (`0–65535`) identifies a specific service/program inside it. `127.0.0.1` (localhost) loops back to the local machine for safe testing.
* **TCP 3-Way Handshake:** `SYN` ➔ `SYN-ACK` ➔ `ACK`.
  * `connect_ex()` returning `0` means `SYN-ACK` was received (**OPEN**).
  * Non-zero error codes (e.g., `10035` / `10061` on Windows) mean **CLOSED** or **FILTERED**.
* **Timeouts (`settimeout`):** Essential so firewalled/silent ports don't freeze the scanner indefinitely.
* **Context Managers (`with`):** Automatically closes sockets even when exceptions occur, preventing resource leaks.
* **Exception Handling (`try...except`):** Catches `socket.gaierror` on unresolvable hostnames so the scanner degrades gracefully instead of crashing.

### 2. Practical Exercises Completed
* Audited local listening ports with `netstat -an`.
* Ran live Python `socket` probes against `127.0.0.1:445` and `127.0.0.1:59999`.
* Triggered a `socket.gaierror` traceback and resolved it in `phantom/modules/recon/prober.py`.

---

## Entry 03 — 2026-11-26: Automated Testing (`pytest`) & Security Guardrails

### 1. Concepts Learned
* **Automated Unit Testing (`pytest`):** Writing `test_*` functions with `assert` statements so code correctness is verified automatically in ~1 second.
* **Reproducible Socket Tests:** Binding a temporary dummy server to port `0` (`server.bind(("127.0.0.1", 0))`) lets the OS pick a free port dynamically, ensuring tests pass on any OS without relying on hardcoded open ports like `445`.
* **Target Scope Guardrails (`ipaddress`):** Using `ipaddress.ip_address()` to distinguish loopback/private IPs (`is_loopback`, `is_private`) from public internet IPs, raising `UnauthorizedTargetError` before any unauthorized scan runs.

### 2. Practical Exercises Completed
* Installed `pytest` into `.venv` and opened the `phantom` workspace in VS Code.
* Wrote `tests/unit/test_prober.py` and ran `pytest -v`.
* Tested `ipaddress` classification on `127.0.0.1` vs `8.8.8.8` and verified all 9 unit tests pass.

---

## Entry 04 — 2026-11-27: CIDR Subnets & Multithreaded Port Scanning

### 1. Concepts Learned
* **CIDR Notation (`/24`, `/29`, `/32`):** Compact way to represent IP ranges. `ipaddress.ip_network().hosts()` generates usable host IPs while skipping the Network ID and Broadcast Address.
* **Concurrency (`ThreadPoolExecutor`):** Running multiple I/O-bound socket probes in parallel instead of sequentially. Capping `max_workers` prevents flooding the network or exhausting OS resources.

### 2. Practical Exercises Completed
* Expanded `192.168.1.0/29` into 6 usable IPs in Python.
* Benchmarked 10-port scan speed before (`5.16s`) and after (`0.54s`) adding `ThreadPoolExecutor` (~9.5x speedup).
* Verified 11/11 unit tests passing in `pytest`.

---

## Entry 05 — 2026-11-29: Structured Data Models (`dataclasses`) & CLI (`argparse`)

### 1. Concepts Learned
* **`@dataclass` & `asdict()`:** Bundling scan metadata (`host`, `open_ports`, `duration_seconds`, `scanned_at`) into clean Python objects that convert to dictionaries/JSON for APIs and frontends.
* **CLI Design (`argparse`):** Building real terminal flags (`--target`, `--ports`, `--json`, `--help`) so tools can be run without editing source code.

### 2. Practical Exercises Completed
* Converted a dataclass to formatted JSON in PowerShell.
* Ran PHANTOM's new `recon.cli` against `127.0.0.1` (13 ports in `0.506s`) and verified `8.8.8.8` is blocked by the scope guardrail.
* Verified 12/12 unit tests passing in `pytest`.

---

## Entry 06 — 2026-11-30: Banner Grabbing & Regex Service Identification

### 1. Concepts Learned
* **Banner Grabbing:** Connecting to open ports and reading server greetings (like `SSH-2.0-...`) or sending protocol probes (like `HEAD / HTTP/1.1`) to uncover `Server:` headers.
* **Bytes vs. Strings:** Sockets transmit raw `bytes` (`b"..."`), requiring `.encode()` before sending and `.decode()` when reading.
* **Regex Extraction (`re.search`):** Writing patterns to extract clean `(service, version)` pairs from multi-line banners, with well-known port fallbacks when banners are empty.

### 2. Practical Exercises Completed
* Probed a temporary local Python HTTP server and observed `Server: SimpleHTTP/0.6 Python/3.13.5`.
* Extracted `8.9p1` from an SSH banner using `re.search`.
* Verified 17/17 unit tests passing across `recon`, `scope`, and `fingerprint`.

---

## Entry 07 — 2026-12-01: Detection Confidence & Chaining RECON ➔ FINGERPRINT

### 1. Concepts Learned
* **Detection Confidence (`high` / `medium` / `low`):** Banner + version match = `high`, banner without version = `medium`, port-number guess only = `low`. Prevents downstream risk scoring from overreacting to unverified guesses.
* **Pipeline Architecture:** Chaining `scan_host()` (`RECON`) directly into `fingerprint_open_ports()` (`FINGERPRINT`) via `assess_host()` produces a single unified JSON assessment.

### 2. Practical Exercises Completed
* Tested `identify_service` on OpenSSH running on non-standard port `8080` vs. silent port `80`.
* Ran `assess_host('127.0.0.1', [135, 445])` end-to-end and verified **19/19** unit tests pass in `pytest`.

---

## Entry 08 — 2026-12-04: CVEs, CVSS & NIST NVD REST API

### 1. Concepts Learned
* **CVE & CVSS:** Global vulnerability IDs (e.g., `CVE-2021-41773`) paired with 0.0–10.0 severity scores (`9.0–10.0` = Critical).
* **The Version-Match Trap:** Detecting a software version string does not prove exploitability (patches/backports or disabled features may mitigate it), so matches are marked `"potential"`.
* **Mocked API Testing (`monkeypatch`):** Replacing `urllib.request.urlopen` in unit tests so tests run fast, reliably, and offline without hitting live NIST rate limits.

### 2. Practical Exercises Completed
* Queried NIST NVD REST API v2.0 live for `Apache 2.4.49` and retrieved `CVE-2021-41773` and `CVE-2021-42013`.
* Verified **23/23** unit tests pass in `pytest`.

---

## Entry 09 — 2026-12-09: SQLite Caching & Parameterized Queries

### 1. Concepts Learned
* **Local SQLite Caching:** Storing NVD API JSON responses locally with a TTL timestamp avoids NIST rate limits and cuts repeat lookup latency from seconds to milliseconds.
* **Parameterized SQL (`?`):** Using `?` placeholders in `sqlite3` prevents SQL Injection when querying or inserting user/service strings.

### 2. Practical Exercises Completed
* Tested in-memory `sqlite3` table creation and parameterized `SELECT`.
* Benchmarked `NVDCache` miss (`3.318s`) vs. hit (`0.003s`) and verified **25/25** unit tests pass.

---

## Entry 10 — 2026-12-09: Contextual Risk Scoring & Explainability

### 1. Concepts Learned
* **CVSS ≠ Risk:** Two hosts with the same CVSS 9.8 vulnerability have completely different real-world risk depending on network exposure (`internet` vs `localhost`), asset criticality, and detection confidence.
* **Explainable Decisions:** Returning the exact weighted formula alongside every `0.0–10.0` score lets security engineers verify and trust prioritization.

### 2. Practical Exercises Completed
* Calculated `Prod Internet DB (10.0)` vs. `Local Test Box (1.94)` for identical `CVSS 9.8` findings.
* Verified **28/28** unit tests pass across Modules 01–04.

---

## Entry 11 — 2026-12-09: Attack Graphs (`NetworkX`) & Cytoscape JSON

### 1. Concepts Learned
* **Directed Graphs (`nx.DiGraph`):** Modeling attack surfaces as one-way paths (`Host ➔ Port ➔ Service ➔ CVE`) using Nodes and Edges.
* **Cytoscape.js Export:** Transforming `NetworkX` nodes and edges into `{nodes: [{data: ...}], edges: [{data: ...}]}` JSON for interactive frontend graph visualization.

### 2. Practical Exercises Completed
* Installed `networkx 3.7` and built a 4-node attack path in Python.
* Exported a live `127.0.0.1` assessment to a 5-node, 4-edge Cytoscape JSON graph and verified **29/29** unit tests pass.

---

## Entry 12 — 2026-12-11: REST APIs, FastAPI & Pydantic Validation

### 1. Concepts Learned
* **REST APIs (`GET` vs `POST`):** Exposing Python security engines over HTTP so web frontends (React) can trigger scans and receive JSON.
* **Pydantic Request Validation:** Enforcing strict port bounds (`1–65535`), max port count (`100`), and timeout limits (`0.1–5.0s`) automatically, returning `422 Unprocessable Entity` on invalid inputs.
* **API Scope Enforcement:** Mapping `UnauthorizedTargetError` to `HTTP 403 Forbidden` so public IPs cannot be scanned via the web API.

### 2. Practical Exercises Completed
* Installed `fastapi`, `uvicorn`, and `httpx` in `.venv`.
* Verified `GET /api/health` (`200`), `POST /api/scan` (`403` for `8.8.8.8`, `422` for port `99999`, `200` for local server) with **33/33** tests passing.

---

## Entry 13 — 2026-12-12: Automated PDF Reporting (`DOSSIER`)

### 1. Concepts Learned
* **PDF Magic Bytes (`%PDF-`):** Every valid PDF begins with `b"%PDF-"`, making it easy to assert file validity in automated tests.
* **Font Encoding Safety:** Built-in PDF fonts like Helvetica expect Latin-1 characters, so normalizing symbols (`×` ➔ `x`) prevents encoding crashes when exporting risk explanations.
* **HTTP File Downloads:** Setting `media_type="application/pdf"` and `Content-Disposition: attachment` instructs browsers to download the generated dossier directly.

### 2. Practical Exercises Completed
* Installed `fpdf2 2.9.0` and generated in-memory `%PDF-` bytes.
* Built `reporter.py` + `POST /api/report` and verified **36/36** unit tests pass.

---

## Entry 14 — 2026-12-13: React, Vite, Tailwind CSS & Frontend-Backend Communication

### 1. Concepts Learned
* **Frontend vs. Backend Tooling:** Node.js & `npm` manage JavaScript packages (`node_modules/`, excluded from Git just like `.venv/`), while Vite bundles React and Tailwind CSS for the browser.
* **`fetch()` API:** How React sends HTTP requests to FastAPI (`http://127.0.0.1:8000/api/health`) and parses JSON responses.

### 2. Practical Exercises Completed
* Verified Node `v24.19.0` and npm `11.17.0`.
* Installed `react`, `react-dom`, `cytoscape`, `tailwindcss`, and `vite` in `frontend/` and verified `npm run build` succeeded in `1.00s`.

---

## Entry 15 — 2026-12-14: Interactive Cytoscape.js Dashboard & Port Debugging

### 1. Concepts Learned
* **Frontend-Backend Port Separation:** FastAPI serves JSON/PDFs on `:8001`, while Vite/React serves the UI on `:5173`. Opening `:8001/` directly returns `404 Not Found` because the UI lives on `:5173`.
* **Windows Port Conflicts (`WinError 10013`):** Making backend URLs configurable via environment variables (`VITE_API_URL`) avoids hardcoded port failures.
* **Cytoscape.js Rendering:** Mounting directed `Host ➔ Port ➔ Service ➔ CVE` graphs with node-type color coding inside a React `useEffect` hook.

### 2. Practical Exercises Completed
* Launched Uvicorn on `--port 8001` and Vite on `:5173` and verified the live PHANTOM dashboard in the browser.

---

## Entry 16 — 2026-12-21: Lilac Cipher OS UI/UX Redesign & Interactive Graph Events

### 1. Concepts Learned
* **Cytoscape Event Listeners (`cy.on("tap", "node", ...)`):** Capturing node clicks inside an imperative graph canvas and lifting selected node metadata back into React state (`NODE_INSPECTOR.TXT`).
* **Design System Consistency:** Pairing editorial serif headlines (`Instrument Serif`) with monospace retro window chrome (`JetBrains Mono`) and accessible high-contrast tables.

### 2. Practical Exercises Completed
* Redesigned `App.jsx` and `AttackMapGraph.jsx` and verified `npm run build` (`31 modules transformed`).

---

## Entry 17 — 2026-12-25: GitHub Actions CI & Docker Containerization

### 1. Concepts Learned
* **Continuous Integration (CI):** Automating `pytest -v` and `npm run build` on cloud Linux runners on every `git push` to catch regressions early.
* **Multi-Stage Docker Builds:** Building the React bundle in a Node container, then copying only `dist/` into a tiny `nginx:alpine` container for production serving.

### 2. Practical Exercises Completed
* Pushed `.github/workflows/ci.yml` and verified green CI run (`29s`) on GitHub Actions.
* Validated `docker compose config` for the 2-container (`backend` + `frontend`) PHANTOM stack.
