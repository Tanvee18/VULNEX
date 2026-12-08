"""Single-process SQLite queue worker for local VULNEX deployments."""
import logging
import time

from vulnex_core import init_core
from vulnex_core import jobs
from vulnex_core import config


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("vulnex.worker")


def main() -> None:
    init_core()
    recovered = jobs.recover_interrupted_jobs()
    if recovered:
        log.info("Requeued %s interrupted assessment(s)", recovered)
    log.info("VULNEX worker started; polling the local SQLite queue")
    while True:
        try:
            if not jobs.run_next_job():
                time.sleep(config.WORKER_POLL_S)
        except KeyboardInterrupt:
            log.info("VULNEX worker stopped")
            return
        except Exception:
            log.exception("Queue worker iteration failed")
            time.sleep(config.WORKER_POLL_S)


if __name__ == "__main__":
    main()
