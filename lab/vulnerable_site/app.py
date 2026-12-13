"""Intentionally vulnerable, fake-data training target. Loopback only locally."""
import argparse
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BANNER = "INTENTIONALLY VULNERABLE - LOCAL LAB ONLY"
DB = sqlite3.connect(":memory:")
DB.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT)")
DB.executemany("INSERT INTO users VALUES(?, ?)", [(1, "Alice Lab"), (2, "Bob Lab")])
DB.commit()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def _send(self, code, body, content_type="text/html", headers=None):
        payload = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/.env":
            return self._send(200, "LAB_DB_PASSWORD=not-a-real-secret\n", "text/plain")
        if parsed.path == "/.git/HEAD":
            return self._send(200, "ref: refs/heads/main\n", "text/plain")
        if parsed.path == "/openapi.json":
            return self._send(200, json.dumps({"openapi": "3.0.0", "paths": {"/api/user": {"get": {"responses": {"200": {}}}}}}), "application/json")
        if parsed.path == "/api/user":
            uid = query.get("id", ["1"])[0]
            row = DB.execute("SELECT id,name FROM users WHERE id=?", (uid,)).fetchone()
            return self._send(200, json.dumps({"user": dict(zip(("id", "name"), row)) if row else None}), "application/json")
        if parsed.path == "/redirect":
            return self._send(302, b"", headers={"Location": query.get("next", ["/"])[0]})
        if parsed.path == "/search":
            value = query.get("q", [""])[0]
            return self._send(200, f"<h1>{BANNER}</h1><p>Search: {value}</p>")
        if parsed.path == "/error":
            return self._send(500, "Traceback (most recent call last): fake_lab.py line 1\nsqlite3.OperationalError: no such table")
        if parsed.path == "/jwt":
            return self._send(200, json.dumps({"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.invalid"}), "application/json")
        if parsed.path == "/source.js.map":
            return self._send(200, json.dumps({"version": 3, "sources": ["app.py"]}), "application/json")
        if parsed.path == "/hardened/":
            return self._send(200, f"<h1>{BANNER}</h1>", headers={"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff"})
        return self._send(200, f"<h1>{BANNER}</h1><a href='/search?q=lab'>search</a><a href='/openapi.json'>api</a><a href='/hardened/'>hardened</a>", headers={"Server": "VULNEX-Lab/0.1", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true", "Set-Cookie": "lab_session=fake; Path=/"})


def validate_bind(host: str, container_mode: bool = False) -> None:
    """Allow non-loopback bind only for an explicitly configured container.

    Docker publishes the container port on host loopback (127.0.0.1); inside the
    container the server must listen on 0.0.0.0 for that forwarding to work.
    Normal local execution remains loopback-only.
    """
    if host in {"127.0.0.1", "localhost", "::1"}:
        return
    if container_mode and host == "0.0.0.0":
        return
    raise ValueError("local lab refuses non-loopback bind outside explicit container mode")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()
    container_mode = os.environ.get("VULNEX_LAB_CONTAINER") == "1"
    try:
        validate_bind(args.host, container_mode)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
