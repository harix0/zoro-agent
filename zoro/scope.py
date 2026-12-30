"""Scope enforcement. Every target is checked here before any tool runs."""
import ipaddress
import re

HOSTNAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")


def load_scope(path):
    with open(path, encoding="utf-8") as f:
        lines = (line.split("#")[0].strip().lower() for line in f)
        return [line for line in lines if line]


def in_scope(target, scope):
    target = target.strip().lower()
    if not HOSTNAME.match(target):  # rejects options, URLs, spaces, ranges
        return False
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        return target in scope  # hostnames must match exactly
    for entry in scope:
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False
