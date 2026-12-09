from types import SimpleNamespace

from vulnex_core.validation import run_lab_validation


class _Result:
    status = 200
    final_url = "http://lab.test/"
    def __init__(self, body, status=200): self.body, self.status = body, status
    def text(self, _limit): return self.body


class _Executor:
    gate = SimpleNamespace(auth=SimpleNamespace(lab_mode=True))
    def fetch(self, url, **_kwargs):
        if "%27" in url: return _Result("sqlite error: near quote: syntax error", status=500)
        if "/search?" in url: return _Result("<vulnex>VULNEXmarker</vulnex>")
        if "/api/users" in url: return _Result('[{"email":"demo@example.test"}]')
        if "/api/preview?" in url: return _Result('{"simulated_response":"Internal demo service"}')
        return _Result('{"token":"eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.x"}')


def test_lab_validation_is_guarded_and_returns_findings():
    ctx = SimpleNamespace(executor=_Executor(), origin="http://lab.test", coverage=[])
    findings = run_lab_validation(ctx)
    assert {item.rule_key for item in findings} == {"api-information-disclosure", "ssrf-simulation", "jwt-configuration", "sqli-error-signal"}
    assert any(item["status"] == "tested" for item in ctx.coverage)


def test_validation_skips_non_lab_authorizations():
    executor = _Executor()
    executor.gate.auth.lab_mode = False
    ctx = SimpleNamespace(executor=executor, origin="http://example.test", coverage=[])
    assert run_lab_validation(ctx) == []
    assert ctx.coverage[0]["status"] == "not_applicable"
