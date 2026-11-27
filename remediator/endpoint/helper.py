"""Root local helper. The network connector communicates over a Unix socket."""

import argparse
import json
import os
import socket
import socketserver
import stat
import struct
from pathlib import Path

from remediator.endpoint.executor import AptExecutor

MAX_MESSAGE = 1024 * 1024


def _read(stream):
    line = stream.readline(MAX_MESSAGE + 1)
    if len(line) > MAX_MESSAGE or not line.endswith(b"\n"):
        raise ValueError("local helper message is too large or incomplete")
    value = json.loads(line)
    if not isinstance(value, dict):
        raise ValueError("local helper message must be an object")
    return value


def _write(stream, value):
    body = json.dumps(value, allow_nan=False).encode() + b"\n"
    if len(body) > MAX_MESSAGE:
        raise ValueError("local helper response exceeds size limit")
    stream.write(body)
    stream.flush()


class HelperClient:
    """Executor proxy used by the unprivileged network connector."""

    def __init__(self, socket_path, timeout=900):
        self.socket_path = str(socket_path)
        self.timeout = timeout

    def _call(self, payload):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(self.timeout)
            client.connect(self.socket_path)
            with client.makefile("rwb") as stream:
                _write(stream, payload)
                response = _read(stream)
        if response.get("error"):
            raise RuntimeError("local patch helper rejected the request")
        if "result" not in response:
            raise RuntimeError("invalid local patch helper response")
        return response["result"]

    def inventory(self):
        return self._call({"operation": "inventory"})

    def execute(self, plan):
        return self._call({"operation": "execute", "plan": plan})


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(30)
        try:
            _, uid, _ = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid not in {0, self.server.allowed_uid}:
                raise ValueError("unauthorized local connector identity")
            request = _read(self.rfile)
            if request == {"operation": "inventory"}:
                result = self.server.executor.inventory()
            elif set(request) == {"operation", "plan"} and request["operation"] == "execute":
                result = self.server.executor.execute(request["plan"])
            else:
                raise ValueError("unsupported local helper operation")
            _write(self.wfile, {"result": result})
        except Exception:
            # Do not expose local command output or configuration secrets.
            try:
                _write(self.wfile, {"error": "local helper rejected request"})
            except (OSError, ValueError):
                pass


def _trusted_file(path):
    path = Path(path)
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
        raise ValueError("helper configuration must be a root-owned nonwritable regular file")
    for parent in path.absolute().parents:
        metadata = parent.stat()
        if metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise ValueError("helper configuration directory must be root-owned and nonwritable")
    return path


def make_helper(config_path, socket_path, uid, gid):
    """Create a root-owned, serial Unix server for one configured endpoint."""
    if os.geteuid() != 0 or not isinstance(uid, int) or uid <= 0 or not isinstance(gid, int) or gid <= 0:
        raise ValueError("helper needs root and a dedicated nonroot connector UID/GID")
    config = json.loads(_trusted_file(config_path).read_text())
    target = config.get("target")
    executor = AptExecutor(target)
    command = target.get("health_command")
    if not command or not Path(command[0]).is_absolute():
        raise ValueError("helper requires a root-owned health-check executable")
    _trusted_file(command[0])
    path = Path(socket_path)
    if not path.is_absolute():
        raise ValueError("helper socket path must be absolute")
    if path.parent in {Path("/"), Path("/run"), Path("/etc"), Path("/var"), Path("/var/run")}:
        raise ValueError("helper socket requires a dedicated service directory")
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    for parent in (path.parent, *path.parent.parents):
        metadata = parent.stat()
        if metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise ValueError("helper socket directory must be root-owned and nonwritable")
    os.chown(path.parent, 0, gid)
    os.chmod(path.parent, 0o750)
    if path.exists() or path.is_symlink():
        raise ValueError("helper socket already exists; inspect stale service before removing it")
    server = socketserver.UnixStreamServer(str(path), _Handler)
    server.allowed_uid = uid
    server.executor = executor
    os.chown(path, 0, gid)
    os.chmod(path, 0o660)
    return server


def run_helper(config_path, socket_path, uid, gid):
    """Run the privileged local service using its independently trusted policy."""
    server = make_helper(config_path, socket_path, uid, gid)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        Path(socket_path).unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--uid", required=True, type=int)
    parser.add_argument("--gid", required=True, type=int)
    args = parser.parse_args(argv)
    run_helper(args.config, args.socket, args.uid, args.gid)


if __name__ == "__main__":
    main()
