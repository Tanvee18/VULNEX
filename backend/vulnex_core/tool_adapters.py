"""Narrow, structured adapters for optional external assessment tools.

Subprocesses are given argument arrays (never a shell string), pinned IP literals,
explicit port lists, time limits, and a reduced environment. Active tool adapters must
not be added here until they can obey the same scope and egress policy.
"""
import ipaddress
import json
import os
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET

from . import config
from .netguard import normalize_host


def _tool_path(name: str, env_name: str) -> str | None:
    configured = os.environ.get(env_name, "").strip()
    if configured:
        return shutil.which(configured) or (configured if os.path.isfile(configured) else None)
    found = shutil.which(name)
    if found:
        return found
    # Prefer workspace-local installations so setup does not depend on PATH.
    candidates = [config.TOOLS_DIR / "bin" / f"{name}.exe", config.TOOLS_DIR / "bin" / name]
    if name == "nmap":
        candidates.extend([config.TOOLS_DIR / "nmap" / "nmap.exe", config.TOOLS_DIR / "nmap.exe"])
    elif name in ("zap.bat", "zap.sh"):
        candidates.extend([config.TOOLS_DIR / "zap" / name, config.TOOLS_DIR / name])
    return str(next((path for path in candidates if path.is_file()), "")) or None


def tool_inventory() -> list[dict]:
    specs = [
        ("subfinder", "subfinder", "passive discovery", True),
        ("nmap", "nmap", "authorized-port TCP connect plus light service/version detection", True),
        ("amass", "amass", "passive discovery; candidates require scope approval", True),
        ("zap", "zap.bat" if os.name == "nt" else "zap.sh", "gated until isolated worker egress is enforced", False),
        ("nuclei", "nuclei", "gated until a reviewed template allowlist and egress policy are enforced", False),
    ]
    env_names = {"subfinder": "VULNEX_SUBFINDER_BIN", "nmap": "VULNEX_NMAP_BIN",
                 "amass": "VULNEX_AMASS_BIN", "zap": "VULNEX_ZAP_BIN",
                 "nuclei": "VULNEX_NUCLEI_BIN"}
    output = []
    docker_runtime = bool(_tool_path("docker", "VULNEX_DOCKER_BIN"))
    for key, binary, purpose, integrated in specs:
        available = bool(_tool_path(binary, env_names.get(key, "VULNEX_UNUSED_TOOL_BIN")))
        container_image = config.NUCLEI_DOCKER_IMAGE if key == "nuclei" else config.ZAP_DOCKER_IMAGE if key == "zap" else None
        container_available = docker_runtime and ((key == "nuclei" and nuclei_docker_available()) or (key == "zap" and zap_docker_available()))
        output.append({"id": key, "available": available, "container_available": container_available,
                       "container_image": container_image, "integrated": integrated, "purpose": purpose})
    for key, binary, purpose, integrated in (
        ("docker", "docker", "local container runtime; used only by explicit local integrations", False),
        ("kubectl", "kubectl", "local Kubernetes CLI; runtime cluster inspection is not automatic", False),
        ("kind", "kind", "optional local Kubernetes cluster manager", False),
    ):
        output.append({"id": key, "available": bool(_tool_path(binary, f"VULNEX_{key.upper()}_BIN")),
                       "integrated": integrated, "purpose": purpose})
    return output


def _minimal_env() -> dict[str, str]:
    allowed = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "APPDATA")
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    # Go scanners persist harmless config/provider state; keep it inside VULNEX.
    tool_home = config.TOOLS_DIR / "runtime"
    appdata = tool_home / "appdata"
    appdata.mkdir(parents=True, exist_ok=True)
    env.update({"HOME": str(tool_home), "USERPROFILE": str(tool_home), "APPDATA": str(appdata)})
    return env


def _run_command(args: list[str], timeout_s: float, should_stop=None) -> subprocess.CompletedProcess:
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=_minimal_env(), shell=False)
    deadline = time.monotonic() + timeout_s
    while True:
        if should_stop and should_stop():
            proc.terminate()
            try:
                proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
            raise InterruptedError("tool process stopped by scan control")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            proc.kill()
            proc.communicate()
            raise TimeoutError("tool process timed out")
        try:
            stdout, stderr = proc.communicate(timeout=min(0.25, remaining))
            return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)
        except subprocess.TimeoutExpired:
            continue


def nuclei_docker_scan(target_url: str, *, should_stop=None) -> list[dict]:
    """Run Nuclei in an isolated Docker container when explicitly enabled.

    The caller must have already validated target_url with ScopeGate. This path
    uses only the reviewed template directory supplied by configuration and
    returns JSONL observations; it never expands scope or follows candidates.
    """
    if not config.NUCLEI_ENABLED:
        raise PermissionError("Nuclei Docker execution is disabled; set VULNEX_ENABLE_NUCLEI=true after review")
    docker = _tool_path("docker", "VULNEX_DOCKER_BIN")
    if not docker:
        raise FileNotFoundError("Docker is not installed or VULNEX_DOCKER_BIN is unset")
    if not config.NUCLEI_TEMPLATE_DIR or not os.path.isdir(config.NUCLEI_TEMPLATE_DIR):
        raise RuntimeError("VULNEX_NUCLEI_TEMPLATE_DIR must point to a reviewed template directory")
    args = [docker, "run", "--rm", "--network", "host", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--tmpfs", "/root/.config:rw,noexec,nosuid,size=8m",
            "--cap-drop=ALL", "--security-opt", "no-new-privileges",
            "-v", f"{config.NUCLEI_TEMPLATE_DIR}:/templates:ro",
            config.NUCLEI_DOCKER_IMAGE, "-jsonl", "-silent", "-no-interactsh",
            "-t", "/templates", "-u", target_url]
    proc = _run_command(args, config.NUCLEI_TIMEOUT_S, should_stop)
    if proc.returncode != 0:
        raise RuntimeError(f"Nuclei Docker exited with code {proc.returncode}: {proc.stderr[-500:]}")
    observations = []
    for line in proc.stdout.splitlines():
        try:
            item = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(item, dict):
            observations.append(item)
    return observations


def nuclei_docker_available() -> bool:
    docker = _tool_path("docker", "VULNEX_DOCKER_BIN")
    if not docker:
        return False
    try:
        result = _run_command([docker, "image", "inspect", config.NUCLEI_DOCKER_IMAGE], 10)
        return result.returncode == 0
    except (OSError, TimeoutError):
        return False


def zap_docker_available() -> bool:
    docker = _tool_path("docker", "VULNEX_DOCKER_BIN")
    if not docker:
        return False
    try:
        result = _run_command([docker, "image", "inspect", config.ZAP_DOCKER_IMAGE], 10)
        return result.returncode == 0
    except (OSError, TimeoutError):
        return False


def zap_docker_baseline(target_url: str, *, should_stop=None) -> list[dict]:
    """Run ZAP's baseline (passive) scan and return its JSON alert report."""
    if not config.ZAP_ENABLED:
        raise PermissionError("ZAP Docker execution is disabled; set VULNEX_ENABLE_ZAP=true after review")
    docker = _tool_path("docker", "VULNEX_DOCKER_BIN")
    if not docker or not zap_docker_available():
        raise FileNotFoundError("ZAP Docker image is not available")
    report_dir = config.TOOLS_DIR / "runtime" / "zap"
    report_dir.mkdir(parents=True, exist_ok=True)
    report = report_dir / "zap-report.json"
    if report.exists():
        report.unlink()
    args = [docker, "run", "--rm", "--network", "host", "--read-only",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--tmpfs", "/home/zap/.ZAP:rw,noexec,nosuid,size=16m",
            "--cap-drop=ALL", "--security-opt", "no-new-privileges",
            "-v", f"{report_dir}:/zap/wrk:rw", config.ZAP_DOCKER_IMAGE,
            "zap-baseline.py", "-t", target_url, "-J", "/zap/wrk/zap-report.json", "-I"]
    proc = _run_command(args, config.ZAP_TIMEOUT_S, should_stop)
    if proc.returncode not in (0, 2):
        raise RuntimeError(f"ZAP baseline exited with code {proc.returncode}: {proc.stderr[-500:]}")
    if not report.exists():
        return []
    try:
        payload = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    alerts = payload.get("site", []) if isinstance(payload, dict) else []
    return alerts if isinstance(alerts, list) else []


def discover_subdomains(domain: str, should_stop=None) -> tuple[str | None, list[str]]:
    """Run passive Subfinder; output is candidate inventory only, never auto-scanned."""
    binary = _tool_path("subfinder", "VULNEX_SUBFINDER_BIN")
    if not binary:
        return None, []
    root = normalize_host(domain)
    proc = _run_command([binary, "-d", root, "-silent"], config.SUBFINDER_TIMEOUT_S, should_stop)
    if proc.returncode != 0:
        raise RuntimeError(f"Subfinder exited with code {proc.returncode}")
    found: set[str] = set()
    for line in proc.stdout.splitlines()[:config.MAX_DISCOVERED_ASSETS * 2]:
        raw = line.strip().lower().rstrip(".")
        if not raw or "*" in raw or ":" in raw:
            continue
        try:
            host = normalize_host(raw)
        except ValueError:
            continue
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        if host == root or host.endswith("." + root):
            found.add(host)
        if len(found) >= config.MAX_DISCOVERED_ASSETS:
            break
    return "subfinder", sorted(found)


def discover_subdomains_amass(domain: str, should_stop=None) -> tuple[str | None, list[str]]:
    """Run Amass passive enumeration; output is candidate inventory only."""
    binary = _tool_path("amass", "VULNEX_AMASS_BIN")
    if not binary:
        return None, []
    root = normalize_host(domain)
    proc = _run_command([binary, "enum", "-passive", "-d", root],
                        config.AMASS_TIMEOUT_S, should_stop)
    if proc.returncode != 0:
        raise RuntimeError(f"Amass exited with code {proc.returncode}")
    found: set[str] = set()
    for line in proc.stdout.splitlines()[:config.MAX_DISCOVERED_ASSETS * 2]:
        raw = line.strip().lower().rstrip(".")
        if not raw or "*" in raw or ":" in raw:
            continue
        try:
            host = normalize_host(raw)
        except ValueError:
            continue
        if host == root or host.endswith("." + root):
            found.add(host)
        if len(found) >= config.MAX_DISCOVERED_ASSETS:
            break
    return "amass", sorted(found)


def nmap_tcp_connect(addresses: list[str], ports: list[int], rps: float, should_stop=None) -> tuple[str, list[dict]]:
    """Run bounded Nmap connect and light service detection on authorized TCP ports only."""
    binary = _tool_path("nmap", "VULNEX_NMAP_BIN")
    if not binary:
        raise FileNotFoundError("Nmap is not installed or VULNEX_NMAP_BIN is unset")
    ips = sorted({str(ipaddress.ip_address(value)) for value in addresses})
    checked_ports = sorted({int(port) for port in ports})
    if not ips or not checked_ports or any(port < 1 or port > 65535 for port in checked_ports):
        raise ValueError("Nmap requires validated IP addresses and authorized TCP ports")
    args = [binary, "-sT", "-sV", "--version-light", "-Pn", "-n", "--reason", "--max-retries", "1",
            "--host-timeout", f"{config.NMAP_HOST_TIMEOUT_S}s", "--max-rate", str(max(0.1, rps)),
            "-p", ",".join(str(port) for port in checked_ports), "-oX", "-"] + ips
    proc = _run_command(args, config.NMAP_PROCESS_TIMEOUT_S, should_stop)
    if proc.returncode != 0:
        raise RuntimeError(f"Nmap exited with code {proc.returncode}")
    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError as exc:
        raise RuntimeError("Nmap returned invalid XML output") from exc
    rows: list[dict] = []
    for host_node in root.findall("host"):
        address = next((n.get("addr") for n in host_node.findall("address")
                        if n.get("addrtype") in ("ipv4", "ipv6")), None)
        if not address or address not in ips:
            continue
        for port_node in host_node.findall("ports/port"):
            port_id = int(port_node.get("portid", "0"))
            if port_id not in checked_ports or port_node.get("protocol") != "tcp":
                continue
            state_node = port_node.find("state")
            service_node = port_node.find("service")
            service = service_node.get("name", "unidentified") if service_node is not None else "unidentified"
            details = " ".join(filter(None, (
                service_node.get("product") if service_node is not None else None,
                service_node.get("version") if service_node is not None else None,
                service_node.get("tunnel") if service_node is not None else None,
            )))
            rows.append({
                "address": address,
                "port": port_id,
                "state": state_node.get("state", "unknown") if state_node is not None else "unknown",
                "service": f"{service} ({details})" if details else service,
                "reason": state_node.get("reason", "") if state_node is not None else "",
            })
    return "nmap", rows
