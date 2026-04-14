# Guardian-Watch — Real-Time File Integrity Monitor (FIM)

> **SOC Analyst Tooling** — Detect unauthorized file changes using SHA-256 hashing and watchdog-based real-time monitoring.

---

## Project Structure

```
Guardian-Watch/
├── guardian_watch.py   # CLI entry-point
├── hasher.py           # SHA-256 baseline builder & verifier
├── monitor.py          # Watchdog event handler (on_modified / on_created / on_deleted)
├── alerter.py          # Structured logging & colour-coded console output
├── requirements.txt    # Python dependencies
├── baseline.json       # Generated at runtime – SHA-256 index of protected files
├── security_alerts.log # HIGH-severity events (generated at runtime)
└── guardian_watch.log  # Operational INFO log (generated at runtime)
```

---

## How It Works

| Phase | Module | Description |
|-------|--------|-------------|
| **Baseline** | `hasher.py` | Recursively walks the target directory and computes a SHA-256 digest for every readable file. Persists the result to `baseline.json`. |
| **Monitor** | `monitor.py` | Uses the `watchdog` library to subscribe to `on_modified`, `on_created`, and `on_deleted` filesystem events. |
| **Verify** | `hasher.verify_file()` | Re-hashes the affected file and compares against the baseline. Returns a structured result dict. |
| **Alert** | `alerter.py` | HIGH-severity events are written to `security_alerts.log` with a UTC ISO-8601 timestamp and echoed in **red** on the console. |

---

## Installation

```bash
pip install -r requirements.txt
```

---

## Usage

### 1 — Build the baseline only
```bash
python guardian_watch.py --dir "C:\Windows\System32" --baseline
```

### 2 — Start monitoring (requires an existing baseline)
```bash
python guardian_watch.py --dir "C:\Windows\System32" --monitor
```

### 3 — Build baseline **then** immediately start monitoring (recommended)
```bash
python guardian_watch.py --dir "C:\Windows\System32" --baseline --monitor
```

### 4 — Use a custom baseline file path
```bash
python guardian_watch.py --dir /etc --baseline --monitor --baseline-file /var/lib/fim/etc_baseline.json
```

### 5 — Top-level directory only (non-recursive)
```bash
python guardian_watch.py --dir /etc --baseline --monitor --no-recursive
```

---

## Log Format

### `security_alerts.log`  (HIGH-severity)
```
[2026-04-10T13:22:05.123Z] [SEVERITY=HIGH] [EVENT=MODIFIED] FILE='/etc/passwd' | BASELINE_HASH=abc123… | CURRENT_HASH=def456…
[2026-04-10T13:22:07.456Z] [SEVERITY=HIGH] [EVENT=DELETED]  FILE='/etc/shadow' | BASELINE_HASH=aaa111… | CURRENT_HASH=None
[2026-04-10T13:22:09.789Z] [SEVERITY=HIGH] [EVENT=NEW]      FILE='/etc/evil.sh' | BASELINE_HASH=None  | CURRENT_HASH=bbb222…
```

### `guardian_watch.log`  (operational INFO)
```
[2026-04-10T13:21:55.000Z] [SEVERITY=INFO] Building SHA-256 baseline for '/etc' …
[2026-04-10T13:21:58.000Z] [SEVERITY=INFO] Baseline written to 'baseline.json' (342 file(s) indexed).
[2026-04-10T13:22:00.000Z] [SEVERITY=INFO] Observer starting – watching '/etc' (recursive=True)
```

---

## Alert Severity Matrix

| Event | Severity | Written to |
|-------|----------|-----------|
| File **modified** (hash mismatch) | `HIGH` | `security_alerts.log` + console (red) |
| File **deleted** from baseline | `HIGH` | `security_alerts.log` + console (red) |
| File **created** (not in baseline) | `HIGH` | `security_alerts.log` + console (red) |
| Hash **matches** baseline | `OK` | `guardian_watch.log` + console (green) |
| Operational messages | `INFO` | `guardian_watch.log` + console (cyan) |

---

## Security Notes

- Run with **elevated privileges** (Administrator / root) when targeting protected system directories (`C:\Windows\System32`, `/etc`, `/bin`).
- Store `baseline.json` in a **write-protected** or **read-only** location separate from the monitored directory to prevent tampering.
- Rotate `security_alerts.log` automatically (5 MiB × 3 backups) via Python's `RotatingFileHandler`.
