"""
monitor.py  –  Watchdog-based real-time file-system event handler.

Responsibilities
----------------
* Subscribe to on_modified, on_created, and on_deleted events via watchdog.
* Re-hash changed files and delegate result to the alerter.
* Handle transient races (e.g. file removed between event and hash attempt).
* Update the in-memory baseline so subsequent events compare correctly.
"""

import time
from pathlib import Path

from watchdog.events import (
    FileCreatedEvent,
    FileDeletedEvent,
    FileModifiedEvent,
    FileSystemEventHandler,
)
from watchdog.observers import Observer

import alerter
from alerter import SECURITY_LOG, OPERATION_LOG
from hasher import BASELINE_FILE, compute_sha256, verify_file


class IntegrityEventHandler(FileSystemEventHandler):
    """
    Watchdog event handler that performs hash-based integrity checks.

    Parameters
    ----------
    baseline : dict
        The in-memory baseline produced (or loaded) by ``hasher``.
    target_dir : str
        Absolute path being watched – used to filter out directory events.
    """

    # Files written by the tool itself – watching them creates a feedback loop.
    _SELF_FILES = {
        Path(SECURITY_LOG).resolve(),
        Path(OPERATION_LOG).resolve(),
        Path(BASELINE_FILE).resolve(),
    }

    def __init__(self, baseline: dict, target_dir: str) -> None:
        super().__init__()
        self.baseline   = baseline
        self.target_dir = str(Path(target_dir).resolve())

    # ── Internal helpers ─────────────────────────────────────────────────────

    def _is_excluded(self, filepath: str) -> bool:
        """Return True if *filepath* belongs to Guardian-Watch's own artifacts."""
        try:
            return Path(filepath).resolve() in self._SELF_FILES
        except OSError:
            return False

    def _handle_event(self, filepath: str) -> None:
        """Run verify_file and emit the appropriate alert."""
        result = verify_file(filepath, self.baseline)
        alerter.emit_alert(result)
        self._update_baseline(result)

    def _update_baseline(self, result: dict) -> None:
        """
        Keep the in-memory baseline current so repeated events are accurate.

        * modified / new  → store the new hash
        * deleted         → remove the entry
        * ok              → no-op
        """
        status   = result["status"]
        filepath = result["filepath"]

        if status in ("modified", "new") and result["actual"]:
            self.baseline[filepath] = {"sha256": result["actual"]}
        elif status == "deleted":
            self.baseline.pop(filepath, None)

    # ── Watchdog callbacks ───────────────────────────────────────────────────

    def on_modified(self, event: FileModifiedEvent) -> None:
        if event.is_directory or self._is_excluded(event.src_path):
            return
        alerter.emit_info(f"MODIFIED event detected → {event.src_path!r}")
        self._handle_event(event.src_path)

    def on_created(self, event: FileCreatedEvent) -> None:
        if event.is_directory or self._is_excluded(event.src_path):
            return
        alerter.emit_info(f"CREATED event detected  → {event.src_path!r}")
        self._handle_event(event.src_path)

    def on_deleted(self, event: FileDeletedEvent) -> None:
        if event.is_directory or self._is_excluded(event.src_path):
            return
        alerter.emit_info(f"DELETED event detected  → {event.src_path!r}")
        # File is gone – verify_file will return status="deleted"
        self._handle_event(event.src_path)


# ── Monitor lifecycle ─────────────────────────────────────────────────────────

def start_monitor(target_dir: str, baseline: dict, recursive: bool = True) -> None:
    """
    Start the watchdog observer and block until the user interrupts (Ctrl-C).

    Parameters
    ----------
    target_dir : str
        Directory to watch.
    baseline : dict
        Pre-loaded baseline dict (mutated in-place as events arrive).
    recursive : bool
        Whether to watch sub-directories as well (default: True).
    """
    handler  = IntegrityEventHandler(baseline, target_dir)
    observer = Observer()
    observer.schedule(handler, path=target_dir, recursive=recursive)

    alerter.emit_info(
        f"Observer starting – watching {target_dir!r} "
        f"(recursive={recursive})"
    )
    observer.start()

    try:
        while observer.is_alive():
            time.sleep(1)
    except KeyboardInterrupt:
        alerter.emit_info("KeyboardInterrupt received – stopping observer …")
    finally:
        observer.stop()
        observer.join()
        alerter.emit_info("Observer stopped. Guardian-Watch session ended.")
