"""Offline static-analysis adapters. They never make network requests."""
import json
import os
import shutil
import subprocess
from pathlib import Path

from . import config


def _inside_root(path: str | Path) -> Path:
    candidate = Path(path).resolve()
    roots = [Path(value).resolve() for value in os.environ.get("VULNEX_STATIC_ROOTS", str(Path.cwd())).split(os.pathsep) if value]
    if not any(candidate == root or root in candidate.parents for root in roots):
        raise ValueError("static-analysis path is outside VULNEX_STATIC_ROOTS")
    return candidate


def inventory() -> list[dict]:
    tools = ("semgrep", "bandit", "detect-secrets", "gitleaks")
    return [{"id": name, "available": bool(shutil.which(name) or (config.TOOLS_DIR / "venvs" / "scanners" / "Scripts" / f"{name}.exe").exists()),
             "network": False, "status": "available" if (shutil.which(name) or (config.TOOLS_DIR / "venvs" / "scanners" / "Scripts" / f"{name}.exe").exists()) else "unavailable"} for name in tools]


def run_bandit(path: str) -> dict:
    target = _inside_root(path)
    binary = shutil.which("bandit") or str(config.TOOLS_DIR / "venvs" / "scanners" / "Scripts" / "bandit.exe")
    if not Path(binary).exists() and not shutil.which("bandit"):
        return {"status": "unavailable", "reason": "Bandit executable is not installed"}
    proc = subprocess.run([binary, "-q", "-f", "json", str(target)], capture_output=True, text=True, timeout=60,
                          env={"PATH": os.environ.get("PATH", "")})
    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return {"status": "failed", "reason": "Bandit returned invalid JSON"}
    return {"status": "completed" if proc.returncode in (0, 1) else "failed", "tool": "bandit", "results": payload.get("results", [])}
