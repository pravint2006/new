"""APT execution using trusted local policy and fixed argument vectors."""

import os
import re
import selectors
import signal
import subprocess
import time
from pathlib import Path

from remediator.core.models import validate_target
from remediator.core.policy import validate_plan_for_target

MAX_OUTPUT = 1024 * 1024
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?\Z")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~_-]{0,255}\Z")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C",
       "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "l"}


def _bounded_run(argv, *, timeout=120, **kwargs):
    """Collect at most MAX_OUTPUT bytes and terminate the whole timed-out job."""
    process = subprocess.Popen(argv, shell=False, env=ENV, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    chunks = bytearray()
    deadline = time.monotonic() + timeout
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("local command timed out")
            for key, _ in selector.select(min(remaining, 1)):
                block = os.read(key.fileobj.fileno(), 65536)
                if not block:
                    selector.unregister(key.fileobj)
                else:
                    chunks.extend(block)
                    if len(chunks) > MAX_OUTPUT:
                        raise RuntimeError("local command exceeded output limit")
        code = process.wait(timeout=max(0.1, deadline - time.monotonic()))
        return subprocess.CompletedProcess(argv, code, chunks.decode("utf-8", "replace"), "")
    except BaseException:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        raise
    finally:
        selector.close()
        process.stdout.close()


class AptExecutor:
    """Privileged executor. Instantiate only inside the local policy helper."""

    def __init__(self, target, runner=None):
        self.target = validate_target(target)
        self.runner = runner or _bounded_run
        self._deadline = None
        self.restart_services = self.target.get("restart_services", [])
        if (not isinstance(self.restart_services, list)
                or len(self.restart_services) > 64
                or any(not isinstance(unit, str) or not re.fullmatch(
                    r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}\.service", unit)
                    for unit in self.restart_services)):
            raise ValueError("invalid local restart service allowlist")

    def _run(self, argv, timeout=120, allowed=(0,)):
        if self._deadline is not None:
            timeout = min(timeout, self._deadline - time.monotonic())
            if timeout <= 0:
                raise RuntimeError("local operation exceeded its overall time limit")
        completed = self.runner(argv, shell=False, env=ENV.copy(), text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=timeout, check=False)
        if completed.returncode not in allowed:
            # Package-manager output may contain repository credentials.
            raise RuntimeError(f"{Path(argv[0]).name} failed ({completed.returncode})")
        output = completed.stdout or ""
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        if len(output.encode()) > MAX_OUTPUT:
            raise RuntimeError("local command exceeded output limit")
        return completed.returncode, output

    def _local_identity(self):
        values = {}
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip('"')
        _, arch = self._run(["/usr/bin/dpkg", "--print-architecture"])
        actual = (values.get("ID"), values.get("VERSION_ID"), arch.strip())
        expected = (self.target["os"], self.target["os_version"], self.target["arch"])
        if actual != expected or actual[0] not in {"ubuntu", "debian"}:
            raise ValueError("local operating system or architecture differs from policy")

    def _authentication(self):
        _, output = self._run(["/usr/bin/apt-config", "dump"])
        unsafe = ("allowunauthenticated", "allowinsecurerepositories",
                  "allowdowngradetoinsecurerepositories", "allowweakrepositories")
        for line in output.splitlines():
            lowered = line.lower()
            if any(item in lowered for item in unsafe) and re.search(
                    r'"(?:true|yes|1)"', lowered):
                raise ValueError("APT authentication is disabled in local configuration")
        # A per-repository trusted=yes bypasses global authentication settings.
        paths = [Path("/etc/apt/sources.list")]
        directory = Path("/etc/apt/sources.list.d")
        if directory.exists():
            paths.extend(directory.glob("*.list"))
            paths.extend(directory.glob("*.sources"))
        for path in paths:
            if not path.exists():
                continue
            content = "\n".join(line.split("#", 1)[0] for line in path.read_text().splitlines())
            if re.search(r"\b(?:trusted|allow-insecure|allow-weak|allow-downgrade-to-insecure)\s*(?:=|:)\s*(?:yes|true|1)\b", content, re.I):
                raise ValueError("APT repository bypasses signature verification")

    def _package(self, name):
        if not PACKAGE.fullmatch(name) or name not in self.target["allowed_packages"]:
            raise ValueError("package is outside local policy")
        _, installed = self._run([
            "/usr/bin/dpkg-query", "-W", "-f=${db:Status-Status}\\t${Version}\\t${source:Package}\\n", name])
        fields = installed.strip().split("\t")
        if len(fields) != 3 or fields[0] != "installed" or not VERSION.fullmatch(fields[1]):
            raise ValueError("package is not fully installed")
        source_package = fields[2] or name.split(":", 1)[0]
        _, policy = self._run(["/usr/bin/apt-cache", "policy", name])
        candidate_match = re.search(r"^\s*Candidate:\s*(\S+)", policy, re.M)
        if not candidate_match or not VERSION.fullmatch(candidate_match[1]):
            raise ValueError("no repository candidate is available")
        candidate = candidate_match[1]
        _, metadata = self._run(["/usr/bin/apt-cache", "show", f"{name}={candidate}"])
        stanza = self._stanza(metadata)
        if stanza.get("Version") != candidate:
            raise ValueError("candidate metadata version mismatch")
        binary = name.split(":", 1)[0]
        if stanza.get("Package") != binary:
            raise ValueError("candidate package mismatch")
        if stanza.get("Architecture") not in {self.target["arch"], "all"}:
            raise ValueError("candidate architecture mismatch")
        candidate_source = stanza.get("Source", binary).split(" ", 1)[0]
        # apt-cache policy per-package lacks Release Origin. Match its URI to
        # authenticated global policy metadata and reject ambiguous origins.
        _, repositories = self._run(["/usr/bin/apt-cache", "policy"])
        origin = self._origin(policy, repositories, candidate)
        return {"installed_version": fields[1], "candidate_version": candidate,
                "source_package": source_package, "candidate_source_package": candidate_source,
                "repository_origin": origin}

    @staticmethod
    def _stanza(output):
        stanzas = []
        for block in output.strip().split("\n\n"):
            values = {}
            for line in block.splitlines():
                if ": " in line and not line.startswith(" "):
                    key, value = line.split(": ", 1)
                    values[key] = value
            if values:
                stanzas.append(values)
        if not stanzas or any(stanza != stanzas[0] for stanza in stanzas):
            raise ValueError("ambiguous package metadata")
        return stanzas[0]

    def _origin(self, package_policy, repositories, candidate):
        active = False
        entries = []
        for line in package_policy.splitlines():
            version_line = re.match(r"\s*(?:\*\*\*\s+)?(\S+)\s+\d+\s*$", line)
            if version_line:
                active = version_line[1] == candidate
            elif active:
                repository = re.match(r"\s*\d+\s+(\S+://\S+)\s+(\S+)\s+(\S+)\s+Packages", line)
                if repository:
                    entries.append(repository.groups())
        origins = set()
        lines = repositories.splitlines()
        for uri, suite, architecture in entries:
            found = set()
            for index, line in enumerate(lines):
                match = re.match(r"\s*\d+\s+(\S+://\S+)\s+(\S+)\s+(\S+)\s+Packages", line)
                if match and match.groups() == (uri, suite, architecture):
                    for detail in lines[index + 1:index + 4]:
                        release = re.search(r"\brelease\s+(.+)", detail)
                        if release:
                            parts = dict(part.split("=", 1) for part in release[1].split(",") if "=" in part)
                            if "o" in parts:
                                found.add(parts["o"])
            if not found:
                raise ValueError("candidate repository has no trusted Release Origin")
            origins.update(found)
        if len(origins) != 1 or not origins.issubset(set(self.target["allowed_origins"])):
            raise ValueError("candidate repository origin is unapproved or ambiguous")
        return next(iter(origins))

    def inventory(self):
        self._deadline = time.monotonic() + 720
        try:
            self._local_identity()
            self._authentication()
            self._run(["/usr/bin/apt-get", "-o", "APT::Update::Error-Mode=any", "update"], timeout=240)
            packages = {}
            for package in self.target["allowed_packages"]:
                try:
                    packages[package] = self._package(package)
                except ValueError:
                    # An unavailable or unapproved package cannot become a job.
                    continue
            return {"target_id": self.target["id"], "os": self.target["os"],
                    "os_version": self.target["os_version"], "arch": self.target["arch"],
                    "observed_at": int(time.time()), "packages": packages}
        finally:
            self._deadline = None

    def _compare(self, left, operator, right):
        code, _ = self._run(["/usr/bin/dpkg", "--compare-versions", left, operator, right], allowed=(0, 1))
        return code == 0

    def _preflight(self, package, version):
        _, output = self._run(["/usr/bin/apt-get", "--simulate", "--no-remove", "--only-upgrade",
                               "--no-install-recommends", "install", f"{package}={version}"])
        actions = []
        for line in output.splitlines():
            if line.startswith("Remv "):
                raise ValueError("removal is forbidden")
            if line.startswith("Inst "):
                match = re.match(r"Inst\s+(\S+)\s+\[([^\]]+)\]\s+\((\S+)", line)
                if not match or match[1] != package or match[3] != version:
                    raise ValueError("preflight includes an additional package or changed version")
                actions.append(match[1])
        if actions != [package]:
            raise ValueError("preflight did not identify exactly the approved update")

    def _health(self):
        command = self.target.get("health_command")
        if not command:
            raise ValueError("local application health check is required")
        if not isinstance(command, list) or not command or not str(command[0]).startswith("/"):
            raise ValueError("health command must use an absolute executable")
        self._run(command, timeout=30)

    def _runtime_state(self):
        _, output = self._run(["/usr/sbin/needrestart", "-b", "-r", "l"], timeout=60)
        kernel = re.findall(r"^NEEDRESTART-KSTA:\s*(\d+)\s*$", output, re.M)
        if kernel != ["1"]:
            raise ValueError("kernel restart state is unknown or requires a reboot")
        microcode = re.findall(r"^NEEDRESTART-UCSTA:\s*(\d+)\s*$", output, re.M)
        if microcode and microcode != ["1"]:
            raise ValueError("microcode requires reconciliation")
        if re.search(r"^NEEDRESTART-(?:SESS|CONT):", output, re.M):
            raise ValueError("stale user session or container requires its own remediation")
        services = re.findall(r"^NEEDRESTART-SVC:\s*(\S+)\s*$", output, re.M)
        return services

    def _verify_runtime(self, restart=False):
        services = self._runtime_state()
        if services:
            if not restart or not set(services).issubset(set(self.restart_services)):
                raise ValueError("stale runtime services exceed local restart policy")
            for service in services:
                self._run(["/usr/bin/systemctl", "--no-ask-password", "restart", service], timeout=60)
            if self._runtime_state():
                raise ValueError("services still use stale libraries after restart")

    def execute(self, plan):
        validate_plan_for_target(plan, self.target)
        installed = plan["installed_version"]
        self._deadline = time.monotonic() + 720
        try:
            package, version = plan["package"], plan["target_version"]
            if not PACKAGE.fullmatch(package) or not VERSION.fullmatch(version):
                raise ValueError("invalid package or version")
            if Path("/run/reboot-required").exists():
                raise ValueError("pending reboot requires reconciliation before another update")
            self._health()
            self._verify_runtime()
            self._local_identity()
            self._authentication()
            self._run(["/usr/bin/apt-get", "-o", "APT::Update::Error-Mode=any", "update"], timeout=240)
            state = self._package(package)
            if not state:
                raise ValueError("package has no approved candidate")
            installed = state["installed_version"]
            if installed != plan["installed_version"] or state["candidate_version"] != version:
                raise ValueError("package changed since planning")
            if state["source_package"] != plan["evidence"]["source_package"] or state["candidate_source_package"] != state["source_package"]:
                raise ValueError("source package differs from vendor evidence")
            if not self._compare(version, "gt", installed) or not self._compare(version, "ge", plan["evidence"]["fixed_version"]):
                raise ValueError("candidate does not repair the vendor vulnerability")
            self._preflight(package, version)
            # No policy disables signature validation, adds repositories or
            # permits package removal, downgrade, or new dependency packages.
            self._run(["/usr/bin/apt-get", "-y", "--no-remove", "--only-upgrade",
                       "--no-install-recommends", "install", f"{package}={version}"], timeout=240)
            _, actual = self._run(["/usr/bin/dpkg-query", "-W", "-f=${Version}", package])
            installed = actual.strip()
            if installed != version:
                raise ValueError("installed version does not match the authorized update")
            self._verify_runtime(restart=True)
            self._health()
            reboot = Path("/run/reboot-required").exists()
            # Reboot/restart completion needs a durable platform-specific
            # procedure. Keep this job failed until a verified recovery occurs.
            if reboot:
                return self._result(False, installed, False, True, "update installed; reboot and post-reboot verification required")
            return self._result(True, installed, True, False, "approved package installed and application health check passed")
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
            return self._result(False, installed, False, Path("/run/reboot-required").exists(),
                                "execution failed or preflight rejected; inspect local service before retrying")
        finally:
            self._deadline = None

    @staticmethod
    def _result(success, version, healthy, reboot, detail):
        return {"success": success, "installed_version": version, "healthy": healthy,
                "reboot_required": reboot, "observed_at": int(time.time()), "detail": detail}
