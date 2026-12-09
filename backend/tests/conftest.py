import pytest

from vulnex_core import control


@pytest.fixture(autouse=True)
def isolate_process_kill_switch():
    control.KILL.clear()
    control.reset_state_cache()
    yield
    control.KILL.clear()
    control.reset_state_cache()
