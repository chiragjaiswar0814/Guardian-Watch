"""
hasher.py  –  SHA-256 baseline builder and verifier.

Responsibilities
----------------
* Walk every readable file under a target directory and compute its SHA-256 digest.
* Persist the baseline to a JSON file so it survives across restarts.
* Expose helpers to reload the baseline and re-hash individual files on demand.
"""

import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# ── Constants ────────────────────────────────────────────────────────────────
CHUNK_SIZE = 65_536          # 64 KiB read chunks – avoids loading huge files into RAM
BASELINE_FILE = "baseline.json"


# ── Core helpers ─────────────────────────────────────────────────────────────

def compute_sha256(filepath: str) -> Optional[str]:
    """Return the hex-encoded SHA-256 digest of *filepath*, or None on error."""
    sha256 = hashlib.sha256()
    try:
        with open(filepath, "rb") as fh:
            while chunk := fh.read(CHUNK_SIZE):
                sha256.update(chunk)
        return sha256.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None


def _is_readable_file(path: Path) -> bool:
    """Return True when *path* is a regular, readable file (skip symlinks, sockets …)."""
    try:
        mode = path.stat().st_mode
        return stat.S_ISREG(mode) and os.access(path, os.R_OK)
    except OSError:
        return False


# ── Baseline management ──────────────────────────────────────────────────────

def build_baseline(target_dir: str) -> dict:
    """
    Walk *target_dir* recursively, hash every readable file, and return the
    baseline dictionary::

        {
            "/absolute/path/to/file": {
                "sha256": "<hex digest>",
                "size":   <bytes>,
                "mtime":  <unix timestamp float>,
            },
            ...
        }

    Files that cannot be read are silently skipped (their absence means we will
    flag any future appearance as *created*).
    """
    baseline: dict = {}
    root = Path(target_dir).resolve()

    print(f"[*] Building baseline for: {root}")
    count = 0

    for entry in root.rglob("*"):
        if not _is_readable_file(entry):
            continue
        digest = compute_sha256(str(entry))
        if digest is None:
            continue
        try:
            st = entry.stat()
            baseline[str(entry)] = {
                "sha256": digest,
                "size":   st.st_size,
                "mtime":  st.st_mtime,
            }
            count += 1
        except OSError:
            continue

    print(f"[*] Baseline complete – {count} file(s) indexed.")
    return baseline


def save_baseline(baseline: dict, path: str = BASELINE_FILE) -> None:
    """Persist *baseline* to a JSON file, including a creation timestamp."""
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": baseline,
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"[*] Baseline saved → {path}")


def load_baseline(path: str = BASELINE_FILE) -> dict:
    """
    Load and return the *files* sub-dict from a saved baseline JSON.

    Raises ``FileNotFoundError`` when the baseline has not been created yet.
    """
    with open(path, "r", encoding="utf-8") as fh:
        payload = json.load(fh)
    files = payload.get("files", {})
    print(f"[*] Baseline loaded – {len(files)} file(s) in index.")
    return files


def verify_file(filepath: str, baseline: dict) -> dict:
    """
    Re-hash *filepath* and compare against *baseline*.

    Returns a result dict::

        {
            "status":      "ok" | "modified" | "new" | "deleted",
            "filepath":    str,
            "expected":    str | None,   # baseline hash
            "actual":      str | None,   # current hash
            "timestamp":   str,          # ISO-8601 UTC
        }
    """
    now = datetime.now(timezone.utc).isoformat()
    expected = baseline.get(filepath, {}).get("sha256")
    actual   = compute_sha256(filepath)

    if expected is None and actual is None:
        status = "deleted"
    elif expected is None:
        status = "new"
    elif actual is None:
        status = "deleted"
    elif actual != expected:
        status = "modified"
    else:
        status = "ok"

    return {
        "status":    status,
        "filepath":  filepath,
        "expected":  expected,
        "actual":    actual,
        "timestamp": now,
    }
