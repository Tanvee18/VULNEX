"""Low-level network safety primitives: IP classification, host normalisation and
DNS-pinned HTTP(S) connections (we connect to the IP we validated, never re-resolve)."""
import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from . import config

# Never reachable, even for lab authorizations (cloud metadata + link-local).
_ALWAYS_BLOCKED = [
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::/32"),
]

Resolver = Callable[[str], list[str]]


def parse_ip(value: str):
    value = value.strip("[]")
    if "%" in value:
        return None
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def normalize_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError("empty host")
    ip = parse_ip(host)
    if ip is not None:
        return str(ip)
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("invalid host") from exc


def classify_ip(ip) -> str:
    """public | private | loopback | linklocal | metadata | reserved"""
    if any(ip in net for net in _ALWAYS_BLOCKED):
        return "metadata"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "linklocal"
    if ip.is_private:
        return "private"
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified or not ip.is_global:
        return "reserved"
    return "public"


def default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        ip = info[4][0].split("%")[0]
        if ip not in seen:
            seen.append(ip)
    return seen


@dataclass
class RawResponse:
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    truncated: bool


FetchResult = RawResponse


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch_once(url: str, ip: str, method: str = "GET", headers: dict | None = None,
               timeout: float | None = None, max_bytes: int | None = None) -> RawResponse:
    """One HTTP request to a pre-validated IP. Does NOT follow redirects."""
    u = urlsplit(url)
    https = u.scheme == "https"
    port = u.port or (443 if https else 80)
    conn_cls = _PinnedHTTPS if https else _PinnedHTTP
    timeout = timeout or config.REQUEST_TIMEOUT_S
    max_bytes = max_bytes or config.MAX_BODY_BYTES
    conn = conn_cls(u.hostname, port, ip, timeout)
    hdrs = {"User-Agent": config.USER_AGENT, "Accept": "*/*",
            "Accept-Encoding": "identity", "Connection": "close"}
    hdrs.update(headers or {})
    try:
        target = u.path or "/"
        if u.query:
            target += "?" + u.query
        conn.request(method, target, headers=hdrs)
        resp = conn.getresponse()
        body = b"" if method == "HEAD" else resp.read(max_bytes + 1)
        return RawResponse(resp.status, resp.getheaders(), body[:max_bytes], len(body) > max_bytes)
    finally:
        conn.close()


def fetch_public_text(url: str, resolver: Resolver | None = None, max_bytes: int = 4096) -> str | None:
    """SSRF-safe fetch used for ownership verification: public IPs only, no redirects."""
    resolver = resolver or default_resolver
    u = urlsplit(url)
    host = normalize_host(u.hostname or "")
    ips = resolver(host)
    if not ips:
        return None
    for raw in ips:
        ip = parse_ip(raw)
        if ip is None or classify_ip(ip) != "public":
            return None            # any non-public answer => refuse entirely
    for raw in ips:
        try:
            resp = fetch_once(url, raw, "GET", None, 6, max_bytes)
        except OSError:
            continue
        if resp.status == 200:
            return resp.body.decode("utf-8", errors="replace")
        return None
    return None
