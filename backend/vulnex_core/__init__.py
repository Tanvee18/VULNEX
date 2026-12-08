"""vulnex_core - additive security core for VULNEX.

Mount in backend/main.py:
    from vulnex_core import router as core_router, init_core
    init_core()
    app.include_router(core_router)
"""
from . import db
from .router import router


def init_core(db_path=None) -> None:
    if db_path:
        db.configure(db_path)
    db.init()


__all__ = ["router", "init_core"]
