# VULNEX Local Vulnerable Lab

These targets contain fake data and deliberately weak behavior. Native servers bind only to loopback. Docker mode opts into an internal container bind, while Compose publishes only `127.0.0.1:8081` or `127.0.0.1:5005` on the host. They are not production applications and must not be exposed to a network.

Run with `python lab/vulnerable_site/app.py`. The lab is a training fixture; benchmark output must come from actual VULNEX records.
