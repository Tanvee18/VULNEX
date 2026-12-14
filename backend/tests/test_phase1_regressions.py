"""Regression tests for shared process safety state and loopback lab containers."""
from __future__ import annotations

import importlib.util
import queue
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from vulnex_core import control, db

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent

_WORKER = r"""
import sys, time
from vulnex_core import control, db
db.configure(sys.argv[1])
db.init()
control.reset_state_cache()
print("READY", flush=True)
last = None
deadline = time.monotonic() + 20
while time.monotonic() < deadline:
    state = control.is_engaged()
    if state != last:
        print("ENGAGED" if state else "DISENGAGED", flush=True)
        last = state
    time.sleep(0.1)
"""


def _wait_event(events: queue.Queue[str], expected: str, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    seen = []
    while time.monotonic() < deadline:
        try:
            item = events.get(timeout=max(0.05, deadline - time.monotonic()))
        except queue.Empty:
            break
        seen.append(item)
        if item == expected:
            return
    raise AssertionError(f"worker did not report {expected}; observed {seen}")


def test_kill_switch_engagement_and_disengagement_cross_process(tmp_path):
    shared = tmp_path / "shared.db"
    db.configure(shared)
    db.init()
    control.disengage_kill_switch("test setup", "phase1-test")
    control.reset_state_cache()

    process = subprocess.Popen(
        [sys.executable, "-c", _WORKER, str(shared)],
        cwd=BACKEND,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    events: queue.Queue[str] = queue.Queue()

    def read_output():
        assert process.stdout is not None
        for line in process.stdout:
            events.put(line.strip())

    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    try:
        _wait_event(events, "READY")
        _wait_event(events, "DISENGAGED")
        control.engage_kill_switch("cross-process engagement", "phase1-test")
        _wait_event(events, "ENGAGED")
        control.disengage_kill_switch("cross-process disengagement", "phase1-test")
        _wait_event(events, "DISENGAGED")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_kill_switch_engagement_is_immediate_in_current_process(tmp_path):
    db.configure(tmp_path / "immediate.db")
    db.init()
    control.disengage_kill_switch("setup", "phase1-test")
    control.reset_state_cache()
    assert control.is_engaged() is False
    control.engage_kill_switch("immediate", "phase1-test")
    assert control.is_engaged() is True
    assert control.KILL.is_set()


def test_kill_switch_database_failure_is_fail_closed(tmp_path, monkeypatch):
    db.configure(tmp_path / "outage.db")
    db.init()
    control.disengage_kill_switch("setup", "phase1-test")
    control.KILL.clear()
    control.reset_state_cache()

    def unavailable():
        raise sqlite3.OperationalError("simulated database outage")

    monkeypatch.setattr(db, "read", unavailable)
    assert control.is_engaged() is True
    assert control.KILL.is_set()


def _load_simple_lab():
    path = REPO / "lab" / "vulnerable_site" / "app.py"
    spec = importlib.util.spec_from_file_location("phase1_simple_lab", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_simple_lab_bind_policy_requires_explicit_container_mode():
    lab = _load_simple_lab()
    for host in ("127.0.0.1", "localhost", "::1"):
        lab.validate_bind(host, container_mode=False)
        lab.validate_bind(host, container_mode=True)
    with pytest.raises(ValueError, match="refuses non-loopback"):
        lab.validate_bind("0.0.0.0", container_mode=False)
    lab.validate_bind("0.0.0.0", container_mode=True)
    with pytest.raises(ValueError, match="refuses non-loopback"):
        lab.validate_bind("192.168.1.10", container_mode=True)


def test_simple_lab_main_starts_on_loopback_by_default(tmp_path):
    """The documented native lab entry point must not fail before binding."""
    script = REPO / "lab" / "vulnerable_site" / "app.py"
    process = subprocess.Popen(
        [sys.executable, str(script), "--host", "127.0.0.1", "--port", "0"],
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(0.3)
        assert process.poll() is None, process.stderr.read() if process.stderr else "lab exited"
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_both_docker_labs_publish_host_ports_only_on_loopback():
    simple_dir = REPO / "lab" / "vulnerable_site"
    flask_dir = REPO / "lab" / "VULNEX_Vulnerable_Web_Lab"
    simple_dockerfile = (simple_dir / "Dockerfile").read_text(encoding="utf-8")
    flask_dockerfile = (flask_dir / "Dockerfile").read_text(encoding="utf-8")
    simple_compose = (simple_dir / "docker-compose.yml").read_text(encoding="utf-8")
    flask_compose = (flask_dir / "docker-compose.yml").read_text(encoding="utf-8")

    for dockerfile in (simple_dockerfile, flask_dockerfile):
        assert "VULNEX_LAB_CONTAINER=1" in dockerfile
    assert "VULNEX_LAB_PORT=8081" in simple_dockerfile
    assert "VULNEX_LAB_PORT=5005" in flask_dockerfile
    assert "127.0.0.1:8081:8081" in simple_compose
    assert "127.0.0.1:5005:5005" in flask_compose
    assert "0.0.0.0:8081" not in simple_compose
    assert "0.0.0.0:5005" not in flask_compose

    flask_source = (flask_dir / "app.py").read_text(encoding="utf-8")
    assert 'app.secret_key = "vulnex-demo-secret-do-not-use"' not in flask_source
    assert 'host = "0.0.0.0" if container_mode else "127.0.0.1"' in flask_source


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{json .ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.skipif(not _docker_available(), reason="Docker daemon is not available")
def test_docker_simple_lab_starts_and_answers_on_host_loopback():
    """Real container startup check; skipped rather than simulated without Docker."""
    compose_dir = REPO / "lab" / "vulnerable_site"
    try:
        subprocess.run(
            ["docker", "compose", "up", "-d", "--build"],
            cwd=compose_dir,
            check=True,
            capture_output=True,
            text=True,
            timeout=240,
        )
        deadline = time.monotonic() + 30
        last_error = None
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen("http://127.0.0.1:8081/", timeout=2) as response:
                    body = response.read().decode("utf-8", errors="replace")
                    assert response.status == 200
                    assert "INTENTIONALLY VULNERABLE" in body
                    return
            except Exception as exc:
                last_error = exc
                time.sleep(0.5)
        raise AssertionError(f"container did not become ready: {last_error}")
    finally:
        subprocess.run(
            ["docker", "compose", "down", "-v"],
            cwd=compose_dir,
            capture_output=True,
            text=True,
            timeout=60,
        )
