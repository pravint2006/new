"""Independent, deterministic approval of a proposed exact-package update.

The reviewer reads evidence and inventory; it cannot enqueue or execute work.
It reconstructs eligibility rather than trusting a planner's approval flag.
"""

from copy import deepcopy
import time

from remediator.core.models import (
    validate_finding,
    validate_inventory,
    validate_plan,
    validate_target,
)
from remediator.core.policy import validate_plan_for_target
from remediator.integrations.planner import build_plan


class ReviewerAgent:
    def review(self, plan, finding, target, inventory, now=None):
        """Return a defensive copy only after policy and reconstruction agree.

        Generation IDs and timestamps can differ from a reconstructed plan. The
        original proposal must nevertheless be live, have at most a one-hour
        lifetime, and match every independently reconstructed semantic field.
        Input validation and unavailable version checks fail closed.
        """
        now = int(time.time()) if now is None else now
        if type(now) is not int or now < 0:
            raise ValueError("Invalid review timestamp")
        proposal = validate_plan(plan)
        finding = validate_finding(finding)
        target = validate_target(target)
        inventory = validate_inventory(inventory)
        if proposal["expires_at"] - proposal["created_at"] > 3600:
            raise ValueError("Proposed plan exceeds the one-hour lifetime")
        validate_plan_for_target(proposal, target, now=now)
        expected = build_plan(finding, target, inventory, proposal["evidence"], now=now)
        if expected is None:
            raise ValueError("Independent review found no eligible matching update")
        semantic_keys = set(proposal) - {"id", "created_at", "expires_at"}
        if any(proposal[key] != expected[key] for key in semantic_keys):
            raise ValueError("Proposed plan differs from independently verified inputs")
        return deepcopy(proposal)
