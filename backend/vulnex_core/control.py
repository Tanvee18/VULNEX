"""Global kill switch. When set, every ScopedExecutor refuses to send any further request."""
import threading

KILL = threading.Event()
