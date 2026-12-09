from pathlib import Path

import pytest

from vulnex_core.static_tools import _inside_root, inventory


def test_static_path_rejects_escape(tmp_path, monkeypatch):
    monkeypatch.setenv("VULNEX_STATIC_ROOTS", str(tmp_path))
    with pytest.raises(ValueError):
        _inside_root(tmp_path.parent)


def test_static_inventory_reports_real_availability():
    rows = inventory()
    assert rows and all(row["network"] is False for row in rows)
    assert all(row["status"] in {"available", "unavailable"} for row in rows)
