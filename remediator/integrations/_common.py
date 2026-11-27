"""Small shared input and transport checks for integrations."""

import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?\Z")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~\-]*\Z")


def package(value):
    if not isinstance(value, str) or len(value) > 256 or not PACKAGE.fullmatch(value):
        raise ValueError("invalid package name")
    return value


def version(value):
    if not isinstance(value, str) or len(value) > 256 or not VERSION.fullmatch(value):
        raise ValueError("invalid Debian package version")
    return value


def cve(value):
    if not isinstance(value, str) or not CVE.fullmatch(value):
        raise ValueError("invalid CVE identifier")
    return value


def epoch(value):
    if isinstance(value, bool):
        raise ValueError("invalid timestamp")
    if isinstance(value, int) and value >= 0:
        return value
    if isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if stamp.tzinfo is not None:
                return int(stamp.timestamp())
        except ValueError:
            pass
    raise ValueError("invalid UTC timestamp")


def fresh(stamp, now, max_age=86400):
    return isinstance(stamp, int) and not isinstance(stamp, bool) and 0 <= now - stamp <= max_age


def source_name(value, binary):
    if value is None:
        return package(binary)
    if not isinstance(value, str):
        raise ValueError("invalid source package")
    # dpkg Source fields may include a parenthesized source version.
    match = re.fullmatch(r"([a-z0-9][a-z0-9+.-]*)(?: \([^()\s]+\))?", value)
    if not match:
        raise ValueError("invalid source package")
    return package(match.group(1))


def trusted_source(url, os_name):
    parsed = urllib.parse.urlsplit(url)
    host = {"ubuntu": "ubuntu.com", "debian": "security-tracker.debian.org"}.get(os_name)
    prefix = {"ubuntu": "/security/", "debian": "/tracker/"}.get(os_name)
    if (not host or parsed.scheme != "https" or parsed.hostname != host
            or parsed.port not in (None, 443) or parsed.username or parsed.password
            or not parsed.path.startswith(prefix) or parsed.fragment):
        raise ValueError("untrusted vendor advisory URL")
    return url


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("HTTP redirects are refused")


def opener(ca_file=None):
    context = ssl.create_default_context(cafile=ca_file)
    return urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))


def request_json(client, url, *, timeout, body=None, headers=None, method=None, max_bytes=16777216):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request_headers = {"Accept": "application/json", "User-Agent": "remediator/0.1"}
    if data is not None:
        request_headers["Content-Type"] = "application/json"
    request_headers.update(headers or {})
    request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
    try:
        with client.open(request, timeout=timeout) as response:
            if response.status != 200:
                raise RuntimeError("integration returned an unsuccessful response")
            raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise RuntimeError("integration response exceeds size limit")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise RuntimeError("integration response must be a JSON object")
        return parsed
    except (urllib.error.URLError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        # Do not include URLs, credentials, response bodies, or server text.
        raise RuntimeError("integration request failed") from exc
