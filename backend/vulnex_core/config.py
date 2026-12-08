"""Runtime configuration for vulnex_core. Stdlib only."""
import os
import secrets
from pathlib import Path

HOME = Path(os.environ.get("VULNEX_HOME", Path(__file__).resolve().parent.parent))
TOOLS_DIR = Path(os.environ.get("VULNEX_TOOLS_DIR", Path(__file__).resolve().parents[2] / ".tools"))
DEFAULT_DB = Path(os.environ.get("VULNEX_DB", HOME / "vulnex.db"))
TOKEN_TTL_MINUTES = int(os.environ.get("VULNEX_TOKEN_TTL_MIN", "60"))
REQUEST_TIMEOUT_S = float(os.environ.get("VULNEX_REQUEST_TIMEOUT", "8"))
PORT_PROBE_TIMEOUT_S = float(os.environ.get("VULNEX_PORT_PROBE_TIMEOUT", "2"))
MAX_SCOPED_PORTS = int(os.environ.get("VULNEX_MAX_SCOPED_PORTS", "32"))
MAX_DISCOVERED_ASSETS = int(os.environ.get("VULNEX_MAX_DISCOVERED_ASSETS", "500"))
MAX_API_OPERATIONS = max(1, int(os.environ.get("VULNEX_MAX_API_OPERATIONS", "500")))
API_REPLAY_MAX_OPERATIONS = max(0, min(int(os.environ.get("VULNEX_API_REPLAY_MAX_OPERATIONS", "20")), 100))
SUBFINDER_TIMEOUT_S = float(os.environ.get("VULNEX_SUBFINDER_TIMEOUT", "45"))
AMASS_TIMEOUT_S = float(os.environ.get("VULNEX_AMASS_TIMEOUT", "90"))
NMAP_HOST_TIMEOUT_S = int(os.environ.get("VULNEX_NMAP_HOST_TIMEOUT", "45"))
NMAP_PROCESS_TIMEOUT_S = float(os.environ.get("VULNEX_NMAP_TIMEOUT", "90"))
API_SPEC_PATHS = tuple(path.strip() for path in os.environ.get(
    "VULNEX_API_SPEC_PATHS", "/openapi.json,/swagger.json,/v3/api-docs,/api-docs"
).split(",") if path.strip().startswith("/"))
WORKER_POLL_S = float(os.environ.get("VULNEX_WORKER_POLL", "1"))
MAX_BODY_BYTES = 1_000_000
CRAWL_MAX_PAGES = max(1, min(int(os.environ.get("VULNEX_CRAWL_MAX_PAGES", "20")), 100))
MAX_REDIRECTS = 5
MAX_RPS = 20.0          # hard ceiling no authorization can exceed
USER_AGENT = "VULNEX/0.1 (+authorized-assessment)"


def get_secret() -> str:
    """JWT signing secret: env var, else a locally generated file (git-ignore it!)."""
    env = os.environ.get("VULNEX_SECRET")
    if env:
        return env
    path = HOME / ".vulnex_secret"
    if path.exists():
        return path.read_text().strip()
    secret = secrets.token_hex(32)
    path.write_text(secret)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return secret
