"""Validate untrusted JSON before persistence or execution."""

from copy import deepcopy
import re


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}(?::[a-z0-9][a-z0-9_-]{0,31})?\Z")
_VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~\-]{0,255}\Z")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
_ARCH = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
_OS_VERSION = re.compile(r"[0-9]{1,2}(?:\.[0-9]{1,2}){0,2}\Z")
_PLAN_KEYS = {
    "id", "target_id", "finding_id", "cve", "package", "installed_version",
    "target_version", "procedure", "evidence", "created_at", "expires_at",
}


def _object(value):
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return deepcopy(value)


def _text(value, name, limit=1024, pattern=None):
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ValueError(f"Invalid {name}")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError(f"Control characters in {name}")
    if pattern is not None and not pattern.fullmatch(value):
        raise ValueError(f"Invalid {name}")
    return value


def _field(data, name, pattern=None, limit=1024):
    return _text(data.get(name), name, limit, pattern)


def _timestamp(data, name):
    value = data.get(name)
    if type(value) is not int or value < 0 or value > 253402300799:
        raise ValueError(f"Invalid {name}")
    return value


def _boolean(data, name):
    if type(data.get(name)) is not bool:
        raise ValueError(f"Invalid {name}")


def _platform(data):
    if data.get("os") not in ("ubuntu", "debian"):
        raise ValueError("Unsupported operating system")
    _field(data, "os_version", _OS_VERSION)
    _field(data, "arch", _ARCH)


def validate_target(value):
    data = _object(value)
    _field(data, "id", _ID)
    _field(data, "wazuh_agent_id", _ID)
    _platform(data)
    for name in ("allowed_packages", "allowed_origins"):
        entries = data.get(name)
        if not isinstance(entries, list) or not entries or len(entries) > 4096:
            raise ValueError(f"Invalid {name}")
        for entry in entries:
            _text(entry, name, 160, _PACKAGE if name == "allowed_packages" else None)
        if len(set(entries)) != len(entries):
            raise ValueError(f"Duplicate {name}")
    data.setdefault("allow_reboot", False)
    _boolean(data, "allow_reboot")
    health = data.get("health_command")
    if health is not None:
        if not isinstance(health, list) or not health or len(health) > 64:
            raise ValueError("Invalid health_command")
        for argument in health:
            _text(argument, "health_command argument", 4096)
        if not health[0].startswith("/"):
            raise ValueError("Health command requires an absolute executable path")
    return data


def validate_finding(value):
    data = _object(value)
    for name in ("id", "target_id"):
        _field(data, name, _ID)
    _field(data, "cve", _CVE)
    for name in ("package", "source_package"):
        _field(data, name, _PACKAGE)
    _field(data, "installed_version", _VERSION)
    _timestamp(data, "observed_at")
    return data


def validate_observed_asset(value):
    """Validate display-only discovery data independently of execution policy."""
    data = _object(value)
    _field(data, "id", _ID)
    for name in ("display_name", "agent_id", "os", "os_version", "arch"):
        _field(data, name, limit=256)
    return {name: data[name] for name in ("id", "display_name", "agent_id", "os", "os_version", "arch")}


def validate_observed_finding(value):
    """An observed Windows/application package can have a non-Debian name."""
    data = _object(value)
    for name in ("id", "target_id"):
        _field(data, name, _ID)
    _field(data, "cve", _CVE)
    for name in ("package", "source_package", "installed_version"):
        _field(data, name, limit=512)
    _timestamp(data, "observed_at")
    result = {name: data[name] for name in (
        "id", "target_id", "cve", "package", "source_package", "installed_version", "observed_at",
    )}
    for name, limit in (("severity", 32), ("description", 16000), ("package_type", 64), ("package_arch", 64)):
        value = data.get(name, "Unknown" if name == "severity" else "")
        if not isinstance(value, str) or len(value) > limit or "\x00" in value:
            raise ValueError(f"Invalid observed {name}")
        result[name] = value
    return result


def validate_inventory(value):
    data = _object(value)
    _field(data, "target_id", _ID)
    _platform(data)
    _timestamp(data, "observed_at")
    packages = data.get("packages")
    if not isinstance(packages, dict) or len(packages) > 100000:
        raise ValueError("Invalid packages inventory")
    for package, information in packages.items():
        _text(package, "package", 160, _PACKAGE)
        if not isinstance(information, dict):
            raise ValueError("Invalid package information")
        _field(information, "installed_version", _VERSION)
        # A package with no repository candidate is valid inventory, but cannot
        # produce an executable plan. Adapters must handle that case explicitly.
        candidate = information.get("candidate_version")
        if candidate is not None:
            _text(candidate, "candidate_version", 256, _VERSION)
        _field(information, "source_package", _PACKAGE)
        candidate_source = information.get("candidate_source_package")
        if candidate_source is not None:
            _text(candidate_source, "candidate_source_package", 160, _PACKAGE)
        origin = information.get("repository_origin")
        if origin is not None:
            _text(origin, "repository_origin", 160)
    return data


def validate_evidence(value):
    data = _object(value)
    _field(data, "cve", _CVE)
    for name in ("package", "source_package"):
        _field(data, name, _PACKAGE)
    _platform(data)
    _field(data, "fixed_version", _VERSION)
    _field(data, "source_url", limit=2048)
    _timestamp(data, "retrieved_at")
    return data


def validate_plan(value):
    data = _object(value)
    if set(data) != _PLAN_KEYS:
        raise ValueError("Plan has missing or unsupported fields")
    for name in ("id", "target_id", "finding_id"):
        _field(data, name, _ID)
    _field(data, "cve", _CVE)
    _field(data, "package", _PACKAGE)
    for name in ("installed_version", "target_version"):
        _field(data, name, _VERSION)
    if data.get("procedure") != "apt.security_update":
        raise ValueError("Unsupported remediation procedure")
    data["evidence"] = validate_evidence(data.get("evidence"))
    # Reject unknown nested evidence keys as well. Otherwise fields resembling
    # executable instructions could survive inside an otherwise valid plan.
    evidence_keys = {
        "cve", "package", "source_package", "os", "os_version", "arch",
        "fixed_version", "source_url", "retrieved_at",
    }
    if set(data["evidence"]) != evidence_keys:
        raise ValueError("Evidence has missing or unsupported fields")
    created = _timestamp(data, "created_at")
    expires = _timestamp(data, "expires_at")
    if expires <= created:
        raise ValueError("Plan expiry must follow creation")
    return data


def validate_result(value):
    data = _object(value)
    for name in ("success", "healthy", "reboot_required"):
        _boolean(data, name)
    _field(data, "installed_version", _VERSION)
    _timestamp(data, "observed_at")
    detail = data.get("detail")
    if not isinstance(detail, str) or len(detail) > 8192:
        raise ValueError("Invalid result detail")
    if "\x00" in detail:
        raise ValueError("Invalid result detail")
    return data
