# Kavra — by @kizakixd (github.com/KiZakiXD · instagram @iamkizakixd)
"""Scope guard.

Nothing leaves the machine unless the target is inside the scope the
operator declared for the mission. The guard is checked before every
request, including redirect hops, so a target cannot bounce Kavra
onto somebody else's host.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse

DEFAULT_PORTS = {80, 443, 8080, 8443}


class ScopeError(ValueError):
    pass


@dataclass
class Scope:
    """Hosts a mission is allowed to touch.

    Entries are exact hosts (``app.example.com``) or wildcard suffixes
    (``*.example.com``). Private/reserved addresses stay blocked
    unless ``allow_private`` is set, which exists for lab targets.
    """

    hosts: list[str] = field(default_factory=list)
    allow_private: bool = False
    extra_ports: set[int] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.hosts = [h.strip().lower().rstrip(".") for h in self.hosts if h.strip()]

    def host_allowed(self, host: str) -> bool:
        host = host.strip().lower().rstrip(".")
        for entry in self.hosts:
            if entry.startswith("*."):
                suffix = entry[1:]  # ".example.com"
                if host.endswith(suffix) and host != suffix[1:]:
                    return True
            elif host == entry:
                return True
        return False

    def check_url(self, url: str) -> str:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeError(f"scheme not allowed: {parsed.scheme or '(none)'}")
        host = (parsed.hostname or "").lower()
        if not host:
            raise ScopeError("url has no host")
        if not self.host_allowed(host):
            raise ScopeError(f"host outside scope: {host}")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if port not in DEFAULT_PORTS and port not in self.extra_ports:
            raise ScopeError(f"port outside scope: {port}")
        if not self.allow_private:
            self._check_public(host)
        return url

    def _check_public(self, host: str) -> None:
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror:
            return  # resolution failure surfaces later, in the probe
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local:
                raise ScopeError(
                    f"{host} resolves to a non-public address ({ip}); "
                    "pass allow_private for lab targets"
                )


def normalize_target(raw: str) -> str:
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parsed = urlparse(raw)
    if not parsed.hostname:
        raise ScopeError(f"cannot parse target: {raw}")
    return raw.rstrip("/") or raw
