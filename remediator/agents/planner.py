"""Propose patches from trusted evidence without authorizing execution."""

from copy import deepcopy

from remediator.core.models import validate_plan
from remediator.integrations.planner import build_plan


class PlannerAgent:
    """Bounded planner role with an optional, exact-match model selector.

    Component inputs are separate copies. A selector can only confirm the
    original built plan, and never gets a reference to its comparison baseline.
    Independent review and installation remain separate workflow stages.
    """

    def __init__(self, resolver, selector, builder=None):
        self.resolver = resolver
        self.selector = selector
        self.builder = build_plan if builder is None else builder

    def propose(self, finding, target, inventory, now=None):
        if inventory is None:
            return None
        finding, target, inventory = deepcopy((finding, target, inventory))
        evidence = self.resolver.resolve(deepcopy(finding), deepcopy(target))
        if evidence is None:
            return None
        evidence = deepcopy(evidence)
        proposed = self.builder(
            deepcopy(finding), deepcopy(target), deepcopy(inventory),
            deepcopy(evidence), now=now,
        )
        if proposed is None:
            return None
        plan = validate_plan(proposed)
        if plan["evidence"] != evidence:
            raise ValueError("Planner changed the resolved vendor evidence")
        selected = self.selector.select(
            deepcopy(finding), deepcopy(evidence), deepcopy(plan),
        )
        if selected != plan:
            raise ValueError("Selector changed the independently validated plan")
        # Validation rejects unsupported/executable fields even for injected
        # selectors. Return the baseline, never a component-owned reference.
        validate_plan(selected)
        return deepcopy(plan)
