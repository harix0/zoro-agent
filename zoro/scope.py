"""Scope enforcement. Every target is checked here before any tool runs."""
import ipaddress
import re
from urllib.parse import urlparse

# Nmap's -sT/-sV and http/tls checks only support standard host names.
HOSTNAME = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def load_scope(path):
    with open(path, encoding="utf-8") as f:
        return [
            line.split("#", 1)[0].strip().lower()
            for line in f
            if line.split("#", 1)[0].strip()
        ]


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _normalise_ip(value):
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def in_scope(target, scope):
    """True only if target is an in-scope IP or an exact in-scope hostname."""
    if not isinstance(target, str):
        return False
    target = target.strip().lower()
    if not target or any(ch.isspace() for ch in target):
        return False
    if _is_ip(target):
        ip = _normalise_ip(target)
        for entry in scope:
            try:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        return False
    if not HOSTNAME.match(target):
        # Rejects options (-iL), URLs and CIDRs.
        return False
    return target in scope  # hostnames must match exactly


def in_scope_url(url, scope):
    """Validate an http(s) URL against scope (host must be in scope)."""
    if not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if not parsed.hostname:
        return False
    try:
        parsed.port  # raises ValueError on invalid port
    except ValueError:
        return False
    return in_scope(parsed.hostname, scope)
