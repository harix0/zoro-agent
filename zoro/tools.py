"""Scope-gated tool registry. The model picks a tool + JSON args, never shell."""
import re
import shlex
import socket
import ssl
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone

import requests

from .scope import in_scope, in_scope_url

MAX_OUTPUT = 20000


class ToolError(Exception):
    pass


@dataclass
class RunContext:
    scope: list
    engagement: object
    auto: bool = False


def _require_scope(target, scope):
    if not in_scope(target, scope):
        raise ToolError(f"Refused: {target!r} is not in scope")


def _require_scope_url(url, scope):
    if not in_scope_url(url, scope):
        raise ToolError(f"Refused: {url!r} is not an in-scope http(s) URL")


def _truncate(text, limit=MAX_OUTPUT):
    return text if len(text) <= limit else text[:limit] + "\n...[truncated]"


def _result(ok, command, output, findings=None):
    return {
        "ok": ok,
        "command": command,
        "output": _truncate(output or ""),
        "findings": findings or [],
    }


# --- nmap profiles (fixed args; model can never supply flags) -------------
NMAP_PROFILES = {
    "nmap_quick": (["-sT", "--top-ports", "100"], 600),
    "nmap_services": (["-sT", "-sV", "--top-ports", "1000"], 900),
    "nmap_safe": (["-sT", "-sV", "--top-ports", "100", "--script", "safe"], 900),
}

_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+(open|filtered|closed)\s+(\S+)?\s*(.*)$")


def _nmap_command(name, target):
    flags, _ = NMAP_PROFILES[name]
    return ["nmap", *flags, target]


def _parse_nmap(output):
    findings = []
    for line in output.splitlines():
        m = _PORT_RE.match(line.strip())
        if m and m.group(3) == "open":
            findings.append({
                "kind": "port",
                "port": int(m.group(1)),
                "protocol": m.group(2),
                "service": (m.group(4) or "unknown").strip(),
                "version": (m.group(5) or "").strip(),
            })
    return findings


def _make_nmap_handler(name):
    def handler(args, ctx):
        target = args["target"]
        _require_scope(target, ctx.scope)
        cmd = _nmap_command(name, target)
        _, timeout = NMAP_PROFILES[name]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout, check=False
            )
        except FileNotFoundError:
            return _result(False, shlex.join(cmd), "nmap is not installed")
        except subprocess.TimeoutExpired:
            return _result(False, shlex.join(cmd), f"nmap timed out after {timeout}s")
        output = proc.stdout
        if proc.returncode != 0:
            output += f"\n[exit {proc.returncode}]\n{proc.stderr}"
        return _result(
            proc.returncode == 0,
            shlex.join(cmd),
            output,
            _parse_nmap(proc.stdout),
        )

    return handler


# --- dns / http / tls ------------------------------------------------------
def dns_lookup(args, ctx):
    host = args["host"]
    _require_scope(host, ctx.scope)
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return _result(False, f"resolve {host}", f"DNS lookup failed: {exc}")
    ips = sorted({info[4][0] for info in infos})
    findings = [{"kind": "dns", "host": host, "address": ip} for ip in ips]
    return _result(True, f"resolve {host}", "\n".join(ips), findings)


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def http_headers(args, ctx):
    url = args["url"]
    _require_scope_url(url, ctx.scope)
    try:
        resp = requests.get(url, timeout=15, allow_redirects=True, stream=True)
        body = b""
        for chunk in resp.iter_content(8192):
            body += chunk
            if len(body) >= 65536:
                break
        resp.close()
    except requests.RequestException as exc:
        return _result(False, f"GET {url}", f"Request failed: {exc}")
    title = ""
    m = _TITLE_RE.search(body.decode("utf-8", errors="replace"))
    if m:
        title = " ".join(m.group(1).split())[:200]
    header_lines = [f"{k}: {v}" for k, v in resp.headers.items()]
    output = f"HTTP {resp.status_code} {resp.url}\nTitle: {title}\n" + "\n".join(header_lines)
    finding = {
        "kind": "http",
        "url": resp.url,
        "status": resp.status_code,
        "title": title,
        "server": resp.headers.get("Server", ""),
        "powered_by": resp.headers.get("X-Powered-By", ""),
        "headers": dict(resp.headers),
    }
    return _result(True, f"GET {url}", output, [finding])


def tls_info(args, ctx):
    host = args["host"]
    port = int(args.get("port", 443))
    _require_scope(host, ctx.scope)
    if not (1 <= port <= 65535):
        raise ToolError("port must be 1-65535")
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version()
    except (OSError, ssl.SSLError) as exc:
        return _result(False, f"TLS handshake {host}:{port}", f"TLS check failed: {exc}")
    subject = ", ".join(f"{k}={v}" for rdn in cert.get("subject", ()) for k, v in rdn)
    issuer = ", ".join(f"{k}={v}" for rdn in cert.get("issuer", ()) for k, v in rdn)
    sans = ", ".join(v for k, v in cert.get("subjectAltName", ()) if k == "DNS")
    not_after = cert.get("notAfter", "")
    lines = [
        f"version: {version}",
        f"subject: {subject}",
        f"issuer: {issuer}",
        f"notAfter: {not_after}",
        f"sans: {sans}",
    ]
    finding = {
        "kind": "tls",
        "host": host,
        "port": port,
        "version": version,
        "subject": subject,
        "issuer": issuer,
        "not_after": not_after,
        "sans": sans,
    }
    return _result(True, f"TLS handshake {host}:{port}", "\n".join(lines), [finding])


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    args: dict            # arg name -> "str" | "int"
    required: tuple
    needs_approval: bool
    handler: object

    def schema(self):
        return {"args": self.args, "required": list(self.required)}


TOOLS = {
    "nmap_quick": Tool(
        "nmap_quick",
        "TCP connect scan of the top 100 ports (no version detection).",
        {"target": "str"}, ("target",), True, _make_nmap_handler("nmap_quick"),
    ),
    "nmap_services": Tool(
        "nmap_services",
        "TCP connect scan of the top 1000 ports with service/version detection.",
        {"target": "str"}, ("target",), True, _make_nmap_handler("nmap_services"),
    ),
    "nmap_safe": Tool(
        "nmap_safe",
        "TCP scan with service detection and nmap's 'safe' script category.",
        {"target": "str"}, ("target",), True, _make_nmap_handler("nmap_safe"),
    ),
    "dns_lookup": Tool(
        "dns_lookup",
        "Resolve an in-scope hostname to IP addresses.",
        {"host": "str"}, ("host",), False, dns_lookup,
    ),
    "http_headers": Tool(
        "http_headers",
        "Read-only HTTP GET: status, title, response headers and up to 64KB body.",
        {"url": "str"}, ("url",), False, http_headers,
    ),
    "tls_info": Tool(
        "tls_info",
        "TLS handshake and certificate inspection for host:port (default 443).",
        {"host": "str", "port": "int"}, ("host",), False, tls_info,
    ),
}


def validate_tool_call(name, args):
    if not isinstance(name, str) or name not in TOOLS:
        raise ToolError(f"Unknown tool: {name!r}")
    if not isinstance(args, dict):
        raise ToolError("args must be a JSON object")
    tool = TOOLS[name]
    extra = set(args) - set(tool.args)
    if extra:
        raise ToolError(f"Unexpected args for {name}: {sorted(extra)}")
    for key in tool.required:
        if key not in args:
            raise ToolError(f"Missing required arg for {name}: {key}")
    for key, value in args.items():
        expected = tool.args[key]
        if expected == "str" and not (isinstance(value, str) and value.strip()):
            raise ToolError(f"Arg {key!r} for {name} must be a non-empty string")
        if expected == "int":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ToolError(f"Arg {key!r} for {name} must be an integer")
    return tool


def preview_command(name, args):
    if name in NMAP_PROFILES:
        return shlex.join(_nmap_command(name, args["target"]))
    if name == "http_headers":
        return f"GET {args['url']}"
    if name == "dns_lookup":
        return f"resolve {args['host']}"
    if name == "tls_info":
        return f"TLS handshake {args['host']}:{args.get('port', 443)}"
    return name


def run_tool(name, args, ctx):
    tool = validate_tool_call(name, args)
    try:
        result = tool.handler(args, ctx)
    except ToolError as exc:
        return _result(False, preview_command(name, args), str(exc))
    except Exception as exc:  # keep the loop alive on unexpected tool errors
        return _result(False, preview_command(name, args), f"Tool error: {exc}")
    result.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
    return result
