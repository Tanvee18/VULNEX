# VULNEX Local Vulnerable Lab

This target contains fake data and deliberately weak behavior. It must only be run on loopback. The Python server refuses non-loopback binds; Docker publishes only `127.0.0.1:8081`. It is not a production application and must not be exposed to a network.

Run with `python lab/vulnerable_site/app.py`. The lab is a training fixture; benchmark output must come from actual VULNEX records.
