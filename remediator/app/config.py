"""Load explicit, secret-free configuration for controller or endpoint."""

import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")


def environment(name, minimum=1):
    if not isinstance(name, str) or not _ENV_NAME.fullmatch(name):
        raise ValueError("Invalid environment variable name")
    value = os.environ.get(name, "")
    if len(value) < minimum or "\n" in value or "\r" in value:
        raise ValueError(f"Set environment variable {name} with at least {minimum} characters")
    return value


def _env_name(value):
    if not isinstance(value, str) or not _ENV_NAME.fullmatch(value):
        raise ValueError("Credentials require environment variable names")


def _url(value, loopback_http=False):
    if not isinstance(value, str):
        raise ValueError("A service URL is required")
    try:
        parts = urlsplit(value)
        if not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("Invalid service URL")
        if parts.scheme != "https" and not (
                loopback_http and parts.scheme == "http" and parts.hostname in {"localhost", "127.0.0.1", "::1"}):
            raise ValueError("HTTPS is required")
        if parts.port is not None and not 1 <= parts.port <= 65535:
            raise ValueError("Invalid service port")
    except ValueError as exc:
        raise ValueError("Invalid service URL or HTTPS requirement") from exc


def _target(value):
    # Import lazily so transport tests can use contract-shaped test doubles.
    from remediator.core.models import validate_target
    result = validate_target(value)
    if "restart_services" in result:
        services = result["restart_services"]
        if not isinstance(services, list) or len(services) > 64 or any(
                not isinstance(unit, str) or not re.fullmatch(r"[A-Za-z0-9_.@:-]+\.service", unit)
                for unit in services):
            raise ValueError("Invalid local restart policy")
    return result


def _positive(config, key, default, low, high):
    value = config.get(key, default)
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"Invalid {key}")
    config[key] = value


def validate_config(config):
    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object")
    config = dict(config)
    if "controller_url" in config:
        _url(config["controller_url"])
        config["target"] = _target(config.get("target"))
        _env_name(config.get("token_env"))
        if not isinstance(config.get("helper_socket"), str) or not Path(config["helper_socket"]).is_absolute():
            raise ValueError("Endpoint requires an absolute helper_socket path")
        config.setdefault("state_path", "runtime/connector.db")
        if not isinstance(config["state_path"], str) or not config["state_path"]:
            raise ValueError("Invalid connector state_path")
        _positive(config, "poll_interval", 30, 5, 3600)
        return config
    if not isinstance(config.get("database"), str) or not config["database"]:
        raise ValueError("Controller requires a database path")
    targets = config.get("targets")
    source_config = config.get("wazuh", {})
    observation_only = isinstance(source_config, dict) and source_config.get("discover_assets") is True and config.get("automatic_remediation") is False
    if not isinstance(targets, list) or (not targets and not observation_only):
        raise ValueError("At least one target is required")
    config["targets"] = [_target(target) for target in targets]
    for key in ("id", "wazuh_agent_id", "token_env"):
        values = [target.get(key) for target in config["targets"]]
        if len(set(values)) != len(values):
            raise ValueError(f"Duplicate target {key}")
    for target in config["targets"]:
        _env_name(target.get("token_env"))
    wazuh = config.get("wazuh")
    if not isinstance(wazuh, dict):
        raise ValueError("Wazuh configuration is required")
    if type(wazuh.get("discover_assets", False)) is not bool:
        raise ValueError("discover_assets must be true or false")
    _url(wazuh.get("url"))
    _env_name(wazuh.get("username_env"))
    _env_name(wazuh.get("password_env"))
    ai = config.get("ai", {})
    if not isinstance(ai, dict):
        raise ValueError("Invalid AI configuration")
    provider = ai.get("provider", "ollama")
    if provider not in ("ollama", "openrouter", "nvidia", "litellm"):
        raise ValueError("Unknown AI provider")
    if provider == "openrouter":
        from remediator.ai.selector import OPENROUTER_MODEL

        if ai.get("url") is not None or not ai.get("token_env"):
            raise ValueError("OpenRouter requires token_env and uses a fixed endpoint")
        model = ai.setdefault("model", OPENROUTER_MODEL)
        if not isinstance(model, str) or not model.endswith(":free"):
            raise ValueError("OpenRouter requires an explicit free model")
    elif provider == "nvidia":
        from remediator.ai.selector import NVIDIA_MODEL

        if ai.get("url") is not None or not ai.get("token_env"):
            raise ValueError("NVIDIA NIM requires token_env and uses a fixed endpoint")
        model = ai.setdefault("model", NVIDIA_MODEL)
        if not isinstance(model, str) or not model:
            raise ValueError("Configured AI requires a model")
    elif provider == "litellm":
        from remediator.ai.selector import _endpoint

        _endpoint(ai.get("url"), litellm=True)
        if not ai.get("token_env") or not isinstance(ai.get("model"), str) or not ai["model"]:
            raise ValueError("LiteLLM requires model and token_env")
    elif ai.get("url"):
        _url(ai["url"], loopback_http=True)
        if not isinstance(ai.get("model"), str) or not ai["model"]:
            raise ValueError("Configured AI requires a model")
    if ai.get("token_env"):
        _env_name(ai["token_env"])
    config["ai"] = ai
    if "credentials_file" in config and (not isinstance(config["credentials_file"], str) or not config["credentials_file"]):
        raise ValueError("Invalid credentials_file path")
    listen = config.get("listen")
    if not isinstance(listen, dict) or not isinstance(listen.get("host"), str):
        raise ValueError("Explicit listen configuration is required")
    port = listen.get("port")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("Invalid listen port")
    test_http = config.get("test_http", False)
    if type(test_http) is not bool:
        raise ValueError("Invalid test_http flag")
    if test_http:
        if listen["host"] not in {"127.0.0.1", "localhost"}:
            raise ValueError("Test HTTP requires IPv4 loopback")
    elif not all(isinstance(listen.get(key), str) and listen[key] for key in ("cert_file", "key_file")):
        raise ValueError("TLS certificate and key are required")
    _positive(config, "lease_seconds", 1200, 1, 3600)
    _positive(config, "tick_interval", 30, 1, 3600)
    _positive(config, "verification_timeout", 86400, 30, 604800)
    if type(config.get("automatic_remediation", True)) is not bool:
        raise ValueError("automatic_remediation must be true or false")
    dashboard = config.get("dashboard", {})
    if not isinstance(dashboard, dict):
        raise ValueError("Invalid dashboard configuration")
    if "demo" in dashboard:
        raise ValueError("Demo dashboard mode is only available through ui-demo")
    if dashboard.get("token_env"):
        _env_name(dashboard["token_env"])
    return config


def load_config(path):
    path = Path(path)
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("Configuration exceeds size limit")
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("Cannot read JSON configuration") from exc
    config = validate_config(config)
    # Relative paths consistently resolve beside the configuration file.
    for key in ("database", "state_path", "evidence_file", "ca_file", "credentials_file"):
        if config.get(key) and config[key] != ":memory:":
            config[key] = str((path.parent / config[key]).resolve())
    for section, keys in (("listen", ("cert_file", "key_file")), ("wazuh", ("ca_file",))):
        for key in keys:
            if config.get(section, {}).get(key):
                config[section][key] = str((path.parent / config[section][key]).resolve())
    return config


def load_credentials(config):
    """Load only configured secret names from an owner-private JSON file."""
    name = config.get("credentials_file")
    if name is None:
        return
    path = Path(name)
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077 or metadata.st_uid not in {0, os.geteuid()}:
        raise ValueError("Credential file must be private and owned by the service identity or root")
    if metadata.st_size > 16384:
        raise ValueError("Credential file exceeds size limit")
    credentials = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(credentials, dict):
        raise ValueError("Credential file must contain an object")
    allowed = {target["token_env"] for target in config.get("targets", [])}
    for section, fields in (("wazuh", ("username_env", "password_env")), ("dashboard", ("token_env",)), ("ai", ("token_env",))):
        allowed.update(config.get(section, {})[key] for key in fields if config.get(section, {}).get(key))
    if config.get("token_env"):
        allowed.add(config["token_env"])
    if set(credentials) - allowed:
        raise ValueError("Credential file includes unconfigured environment variable names")
    for key, value in credentials.items():
        _env_name(key)
        if not isinstance(value, str) or not value or "\n" in value or "\r" in value:
            raise ValueError("Invalid credential file value")
    for key, value in credentials.items():
        os.environ.setdefault(key, value)
