"""Runtime configuration for vulnex_core. Stdlib only."""
import os
import secrets
from pathlib import Path

HOME = Path(os.environ.get("VULNEX_HOME", Path(__file__).resolve().parent.parent))
TOOLS_DIR = Path(os.environ.get("VULNEX_TOOLS_DIR", Path(__file__).resolve().parents[2] / ".tools"))
# Canonical database location: backend/vulnex.db (can be overridden with VULNEX_DB env var)
DEFAULT_DB = Path(os.environ.get("VULNEX_DB", Path(__file__).resolve().parents[1] / "vulnex.db"))
TOKEN_TTL_MINUTES = int(os.environ.get("VULNEX_TOKEN_TTL_MIN", "60"))
REQUEST_TIMEOUT_S = float(os.environ.get("VULNEX_REQUEST_TIMEOUT", "8"))
PORT_PROBE_TIMEOUT_S = float(os.environ.get("VULNEX_PORT_PROBE_TIMEOUT", "2"))
MAX_SCOPED_PORTS = int(os.environ.get("VULNEX_MAX_SCOPED_PORTS", "32"))
MAX_DISCOVERED_ASSETS = int(os.environ.get("VULNEX_MAX_DISCOVERED_ASSETS", "500"))
MAX_API_OPERATIONS = max(1, int(os.environ.get("VULNEX_MAX_API_OPERATIONS", "500")))
API_REPLAY_MAX_OPERATIONS = max(0, min(int(os.environ.get("VULNEX_API_REPLAY_MAX_OPERATIONS", "20")), 100))
SUBFINDER_TIMEOUT_S = float(os.environ.get("VULNEX_SUBFINDER_TIMEOUT", "45"))
AMASS_TIMEOUT_S = float(os.environ.get("VULNEX_AMASS_TIMEOUT", "90"))
CT_LOG_ENDPOINT = os.environ.get("VULNEX_CT_LOG_ENDPOINT", "https://crt.sh/?q=%25.{domain}&output=json")
CT_TIMEOUT_S = float(os.environ.get("VULNEX_CT_TIMEOUT", "20"))
CT_MAX_BYTES = int(os.environ.get("VULNEX_CT_MAX_BYTES", "5000000"))
CT_POLL_S = max(0.0, float(os.environ.get("VULNEX_CT_POLL_S", "0")))
NUCLEI_DOCKER_IMAGE = os.environ.get("VULNEX_NUCLEI_DOCKER_IMAGE", "projectdiscovery/nuclei:latest")
NUCLEI_TIMEOUT_S = float(os.environ.get("VULNEX_NUCLEI_TIMEOUT", "120"))
NUCLEI_TEMPLATE_DIR = os.environ.get("VULNEX_NUCLEI_TEMPLATE_DIR", "")
NUCLEI_ENABLED = os.environ.get("VULNEX_ENABLE_NUCLEI", "false").lower() in {"1", "true", "yes"}
ZAP_DOCKER_IMAGE = os.environ.get("VULNEX_ZAP_DOCKER_IMAGE", "zaproxy/zap-stable:latest")
ZAP_TIMEOUT_S = float(os.environ.get("VULNEX_ZAP_TIMEOUT", "180"))
ZAP_ENABLED = os.environ.get("VULNEX_ENABLE_ZAP", "false").lower() in {"1", "true", "yes"}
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
CORS_PROBE_ORIGINS = tuple(origin.strip() for origin in os.environ.get(
    "VULNEX_CORS_PROBE_ORIGINS", "https://vulnex.invalid,https://example.invalid,null"
).split(",") if origin.strip())
LOGIN_LOCKOUT_THRESHOLD = max(1, int(os.environ.get("VULNEX_LOGIN_LOCKOUT_THRESHOLD", "5")))
LOGIN_LOCKOUT_SECONDS = max(1, int(os.environ.get("VULNEX_LOGIN_LOCKOUT_SECONDS", "60")))
OLLAMA_ENABLED = os.environ.get("VULNEX_ENABLE_OLLAMA", "false").lower() in {"1", "true", "yes"}
OLLAMA_ENDPOINT = os.environ.get("VULNEX_OLLAMA_ENDPOINT", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.environ.get("VULNEX_OLLAMA_MODEL", "llama3.1:8b")
OLLAMA_TIMEOUT_S = max(1.0, min(float(os.environ.get("VULNEX_OLLAMA_TIMEOUT", "20")), 60.0))


def get_secret() -> str:
    """JWT signing secret: env var, else a locally generated file (git-ignore it!)."""
    env = os.environ.get("VULNEX_SECRET")
    env_mode = os.environ.get("VULNEX_ENV")
    if env_mode == "production":
        if not env:
            raise RuntimeError("VULNEX_SECRET must be set when VULNEX_ENV=production")
        if len(env) < 32:
            raise RuntimeError("VULNEX_SECRET must be at least 32 characters")
        return env
    # dev mode (or VULNEX_ENV unset): env var, else local file, else generated secret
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
