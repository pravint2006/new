"""Independently corroborate a repair without changing jobs or endpoints."""

from copy import deepcopy


class VerifierAgent:
    """Read endpoint and Wazuh evidence; only the controller closes jobs.

    ``present`` must come from the controller's fresh, complete Wazuh query.
    This role cannot establish source completeness from an empty set alone.
    """

    def __init__(self, store, wazuh):
        self.store = store
        self.wazuh = wazuh

    def verify(self, job, target, present, now):
        """Return True only for an exact, healthy, independently observed repair.

        Malformed evidence fails closed. Operational adapter errors propagate so
        the controller can account for them while leaving the job open.
        """
        if type(now) is not int or now < 0 or not isinstance(present, (set, frozenset)):
            return False
        try:
            job, target = deepcopy(job), deepcopy(target)
            result, plan = job.get("result"), job["plan"]
            target_id = target["id"]
            if job["target_id"] != target_id or plan["target_id"] != target_id:
                return False
            if (not result or result.get("success") is not True or result.get("healthy") is not True
                    or result.get("reboot_required") is not False):
                return False
            result_stamp = result["observed_at"]
            if type(result_stamp) is not int or not 0 <= result_stamp <= now:
                return False
            if result.get("installed_version") != plan["target_version"]:
                return False
            identity = (target_id, plan["cve"], plan["package"])
            if identity in present:
                return False
            inventory = self.store.get_inventory(target_id)
            if not inventory or inventory["target_id"] != target_id:
                return False
            stamp = inventory["observed_at"]
            if type(stamp) is not int or stamp <= result_stamp or stamp > now or now - stamp > 86400:
                return False
            if any(inventory.get(key) != target[key] for key in ("os", "os_version", "arch")):
                return False
            package = inventory["packages"].get(plan["package"], {})
            if package.get("installed_version") != plan["target_version"]:
                return False
            package_name = plan["package"]
            installed = result["installed_version"]
            previous = plan["installed_version"]
        except (AttributeError, KeyError, TypeError):
            return False
        return self.wazuh.confirm_package(
            target, package_name, installed, since=result_stamp, previous_version=previous,
        ) is True
