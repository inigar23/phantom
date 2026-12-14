# PHANTOM — Issue & Debugging Log

Every engineering obstacle, failed test, bug, or unexpected behavior is recorded here with root-cause analysis and lessons learned.

---

## Log Template
```markdown
### Issue #XXX: [Short summary of the bug or failure]
- **Date:** YYYY-MM-DD
- **Module Affected:** [RECON / FINGERPRINT / VULNINTEL / RISK / ATTACK MAP / DOSSIER / INFRA]
- **Error Message / Observed Behavior:**
  [Paste error traceback or describe incorrect behavior]
- **Root Cause:**
  [Why did this happen?]
- **Fix Attempted & Solution:**
  [How was it resolved?]
- **Lesson Learned:**
  [What conceptual or practical insight prevents this in the future?]
```

---

## Resolved Issues

### Issue #001: Nmap CLI missing from system PATH
- **Date:** 2026-11-24
- **Module Affected:** INFRA / SETUP
- **Observed Behavior:** Command `nmap --version` failed with `CommandNotFoundException`.
- **Root Cause:** Nmap is not currently installed or not registered in the Windows system environment PATH.
- **Resolution Plan:** For Phase 0 and the initial exercises of Module 01, we will deliberately use Python's built-in `socket` library to build our own scanner from first principles. Nmap installation will be scheduled prior to Phase 2 (Module 02 integration).
- **Lesson Learned:** Building low-level socket tools first ensures deep understanding of Layer 4 networking before relying on external scanning binaries.

### Issue #002: Windows `WinError 10013` binding Uvicorn to port 8000
- **Date:** 2026-12-14
- **Module Affected:** API / INFRA
- **Error Message / Observed Behavior:**
  `ERROR: [WinError 10013] An attempt was made to access a socket in a way forbidden by its access permissions` when running `uvicorn phantom.api.app:app --reload`.
- **Root Cause:** Port `8000` on Windows had a socket permission/service conflict.
- **Fix Attempted & Solution:** Configured Uvicorn to bind `--port 8001` and updated `frontend/src/App.jsx` to default to `http://127.0.0.1:8001` (with `VITE_API_URL` override support).
- **Lesson Learned:** Always make backend API ports configurable via environment variables (`VITE_API_URL`) instead of hardcoding `8000`.
