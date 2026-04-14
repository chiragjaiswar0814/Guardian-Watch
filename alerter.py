"""
alerter.py  –  Security alerting and structured logging subsystem.

Responsibilities
----------------
* Write HIGH-severity alerts to security_alerts.log in a structured format.
* Write INFO-level operational messages to guardian_watch.log.
* Echo colour-coded output to the console so analysts get real-time feedback.
"""

import logging
import os
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Optional

from colorama import Fore, Style, init as colorama_init

# ── Initialise colorama (auto-reset after every print) ───────────────────────
colorama_init(autoreset=True)

# ── File paths ───────────────────────────────────────────────────────────────
SECURITY_LOG  = "security_alerts.log"
OPERATION_LOG = "guardian_watch.log"

# ── Severity colour map ──────────────────────────────────────────────────────
_SEVERITY_COLOR = {
    "HIGH":   Fore.RED + Style.BRIGHT,
    "MEDIUM": Fore.YELLOW + Style.BRIGHT,
    "INFO":   Fore.CYAN,
    "OK":     Fore.GREEN,
}

# ── Alert status → severity mapping ─────────────────────────────────────────
_STATUS_SEVERITY = {
    "modified": "HIGH",
    "deleted":  "HIGH",
    "new":      "HIGH",
    "ok":       "OK",
}


# ── Logger factory ────────────────────────────────────────────────────────────

def _make_logger(name: str, logfile: str, level: int = logging.DEBUG) -> logging.Logger:
    """Create a rotating file logger capped at 5 MiB × 3 backups."""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger          # already configured in this process

    logger.setLevel(level)
    handler = RotatingFileHandler(
        logfile,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger


# Lazily created on first use so the log files are only created when needed.
_security_logger:  Optional[logging.Logger] = None
_operation_logger: Optional[logging.Logger] = None


def _get_security_logger() -> logging.Logger:  # type: ignore[return]
    global _security_logger
    if _security_logger is None:
        _security_logger = _make_logger("security", SECURITY_LOG)
    return _security_logger


def _get_operation_logger() -> logging.Logger:  # type: ignore[return]
    global _operation_logger
    if _operation_logger is None:
        _operation_logger = _make_logger("operation", OPERATION_LOG)
    return _operation_logger


# ── Public API ────────────────────────────────────────────────────────────────

def emit_alert(result: dict) -> None:
    """
    Emit a structured alert for a file-integrity event.

    *result* is the dict produced by ``hasher.verify_file()``.

    HIGH-severity events (modified / deleted / new) are written to
    ``security_alerts.log`` **and** echoed to stdout in red.
    OK events are written to the operational log only.
    """
    status   = result["status"]
    severity = _STATUS_SEVERITY.get(status, "INFO")
    ts       = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    filepath = result["filepath"]
    expected = result.get("expected", "N/A")
    actual   = result.get("actual",   "N/A")

    line = (
        f"[{ts}] [SEVERITY={severity}] [EVENT={status.upper()}] "
        f"FILE={filepath!r} | "
        f"BASELINE_HASH={expected} | "
        f"CURRENT_HASH={actual}"
    )

    color = _SEVERITY_COLOR.get(severity, "")

    if severity == "HIGH":
        _get_security_logger().critical(line)
        print(f"{color}⚠  ALERT  {line}{Style.RESET_ALL}")
    else:
        _get_operation_logger().info(line)
        print(f"{color}✔  OK     FILE={filepath!r}{Style.RESET_ALL}")


def emit_info(message: str) -> None:
    """Write an operational INFO message to the operational log and stdout."""
    ts   = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    line = f"[{ts}] [SEVERITY=INFO] {message}"
    _get_operation_logger().info(line)
    print(f"{_SEVERITY_COLOR['INFO']}ℹ  {line}{Style.RESET_ALL}")


def emit_warning(message: str) -> None:
    """Write a MEDIUM-severity warning to the security log and stdout."""
    ts   = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    line = f"[{ts}] [SEVERITY=MEDIUM] {message}"
    _get_security_logger().warning(line)
    print(f"{_SEVERITY_COLOR['MEDIUM']}⚡ WARN   {line}{Style.RESET_ALL}")


def print_banner() -> None:
    """Print the Guardian-Watch ASCII banner to stdout."""
    banner = f"""
{Fore.CYAN}{Style.BRIGHT}
╔══════════════════════════════════════════════════════════════╗
║          G U A R D I A N - W A T C H  v1.0                  ║
║          Real-Time File Integrity Monitor (FIM)              ║
║          Role: SOC Analyst Tooling                           ║
╚══════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}"""
    print(banner)
