"""list-deployment-strategies-item-matches-get-after-update."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployment-strategies-item-matches-get-after-update"
GROUP = "relation"
SERVICES = ["appconfig"]

_TAG = {"sim2real": "deployment-strategy-relation"}
_FIELDS = (
    "DeploymentDurationInMinutes", "Description", "FinalBakeTimeInMinutes", "GrowthFactor",
    "GrowthType", "Id", "Name", "ReplicateTo",
)


def _drop_strategy(ac, strategy_id: str):
    def _run() -> None:
        try:
            ac.delete_deployment_strategy(DeploymentStrategyId=strategy_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _run


def _listed(ac, wanted: set) -> dict:
    """The account's ListDeploymentStrategies items whose Id is in ``wanted``."""
    found: dict = {}
    for page in ac.get_paginator("list_deployment_strategies").paginate():
        for item in page["Items"]:
            if item["Id"] in wanted:
                assert item["Id"] not in found, f"strategy {item['Id']!r} listed twice"
                found[item["Id"]] = item
    return found


def _listed_until(ac, wanted: set, settled, budget_s: float) -> dict:
    """Re-list until ``settled(found)`` holds; raise with the last listing when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _listed(ac, wanted)
        if settled(found):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"the listing never settled within {budget_s}s: {found!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListDeploymentStrategies item and GetDeploymentStrategy agree on every field for the
    strategies the caller made, and keep agreeing once UpdateDeploymentStrategy changes one.
    """
    ac = ctx.client("appconfig")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60))

    specs = {
        "steady": dict(DeploymentDurationInMinutes=12, FinalBakeTimeInMinutes=4, GrowthFactor=20.0,
                       GrowthType="LINEAR", Description="linear ring rollout"),
        "surge": dict(DeploymentDurationInMinutes=30, FinalBakeTimeInMinutes=0, GrowthFactor=7.5,
                      GrowthType="EXPONENTIAL", Description="exponential ring rollout"),
    }
    ids: dict[str, str] = {}
    for label, spec in specs.items():
        name = ctx.unique_name(f"sim2real-ds-{label}-")
        made = ac.create_deployment_strategy(Name=name, ReplicateTo="NONE", Tags=_TAG, **spec)
        ctx.on_cleanup(_drop_strategy(ac, made["Id"]))
        assert re.fullmatch(r"[a-z0-9]{4,7}", made["Id"]), f"strategy id has an unexpected form: {made['Id']!r}"
        ids[label] = made["Id"]
        spec.update(Name=name, ReplicateTo="NONE", Id=made["Id"])

    wanted = set(ids.values())
    listed = _listed_until(ac, wanted, lambda f: set(f) == wanted, budget)
    for label, sid in ids.items():
        got = ac.get_deployment_strategy(DeploymentStrategyId=sid)
        for field in _FIELDS:
            assert listed[sid].get(field) == got.get(field), (
                f"{label}: {field} lists as {listed[sid].get(field)!r}, Get says {got.get(field)!r}"
            )
            assert got.get(field) == specs[label][field], (
                f"{label}: {field} is {got.get(field)!r}, created with {specs[label][field]!r}"
            )

    changed = dict(DeploymentDurationInMinutes=25, FinalBakeTimeInMinutes=9, GrowthFactor=50.0,
                   GrowthType="EXPONENTIAL", Description="widened ring rollout")
    ac.update_deployment_strategy(DeploymentStrategyId=ids["steady"], **changed)
    specs["steady"].update(changed)

    def _caught_up(found: dict) -> bool:
        item = found.get(ids["steady"])
        return item is not None and all(item.get(k) == v for k, v in changed.items())

    after = _listed_until(ac, wanted, _caught_up, budget)
    for label, sid in ids.items():
        got = ac.get_deployment_strategy(DeploymentStrategyId=sid)
        for field in _FIELDS:
            assert after[sid].get(field) == got.get(field), (
                f"after update, {label}: {field} lists as {after[sid].get(field)!r}, "
                f"Get says {got.get(field)!r}"
            )
            assert got.get(field) == specs[label][field], (
                f"after update, {label}: {field} is {got.get(field)!r}, expected {specs[label][field]!r}"
            )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
