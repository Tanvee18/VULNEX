import json
from types import SimpleNamespace

from vulnex_core import tool_adapters


def test_nuclei_adapter_requires_explicit_enable(monkeypatch, tmp_path):
    monkeypatch.setattr(tool_adapters.config, "NUCLEI_ENABLED", False)
    monkeypatch.setattr(tool_adapters.config, "NUCLEI_TEMPLATE_DIR", str(tmp_path))
    try:
        tool_adapters.nuclei_docker_scan("http://lab.test/")
    except PermissionError as exc:
        assert "disabled" in str(exc)
    else:
        raise AssertionError("Nuclei must remain opt-in")


def test_nuclei_adapter_parses_jsonl(monkeypatch, tmp_path):
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    monkeypatch.setattr(tool_adapters.config, "NUCLEI_ENABLED", True)
    monkeypatch.setattr(tool_adapters.config, "NUCLEI_TEMPLATE_DIR", str(template_dir))
    monkeypatch.setattr(tool_adapters, "_tool_path", lambda *_args: "docker")
    monkeypatch.setattr(tool_adapters, "_run_command", lambda *args, **kwargs: SimpleNamespace(
        returncode=0, stdout=json.dumps({"template-id": "safe-check"}) + "\n", stderr=""))
    observations = tool_adapters.nuclei_docker_scan("http://lab.test/")
    assert observations == [{"template-id": "safe-check"}]


def test_nuclei_docker_available_checks_the_nuclei_image(monkeypatch):
    calls = []
    monkeypatch.setattr(tool_adapters, "_tool_path", lambda *_args: "docker")
    monkeypatch.setattr(tool_adapters, "_run_command", lambda args, *_args, **_kwargs: (calls.append(args) or SimpleNamespace(returncode=0)))
    assert tool_adapters.nuclei_docker_available() is True
    assert calls and calls[0][:3] == ["docker", "image", "inspect"]
    assert tool_adapters.config.NUCLEI_DOCKER_IMAGE in calls[0]


def test_zap_adapter_rejects_unexpected_exit(monkeypatch, tmp_path):
    monkeypatch.setattr(tool_adapters.config, "ZAP_ENABLED", True)
    monkeypatch.setattr(tool_adapters.config, "TOOLS_DIR", tmp_path)
    monkeypatch.setattr(tool_adapters, "_tool_path", lambda *_args: "docker")
    monkeypatch.setattr(tool_adapters, "zap_docker_available", lambda: True)
    monkeypatch.setattr(tool_adapters, "_run_command", lambda *args, **kwargs: SimpleNamespace(returncode=1, stdout="", stderr="failed"))
    try:
        tool_adapters.zap_docker_baseline("http://lab.test/")
    except RuntimeError as exc:
        assert "exited with code 1" in str(exc)
    else:
        raise AssertionError("ZAP failures must not be treated as clean scans")
