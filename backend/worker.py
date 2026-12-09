"""Single-process SQLite queue worker for local VULNEX deployments."""
import logging
import time

from vulnex_core import init_core
from vulnex_core import jobs
from vulnex_core import config
from vulnex_core import ct_monitor


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("vulnex.worker")


def main() -> None:
    init_core()
    recovered = jobs.recover_interrupted_jobs()
    if recovered:
        log.info("Requeued %s interrupted assessment(s)", recovered)
    log.info("VULNEX worker started; polling the local SQLite queue")
    last_ct_poll = 0.0
    while True:
        try:
            now = time.monotonic()
            if config.CT_POLL_S and now - last_ct_poll >= config.CT_POLL_S:
                results = ct_monitor.monitor_verified_authorizations()
                if results:
                    log.info("CT monitor checked %s authorization(s)", len(results))
                last_ct_poll = now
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
