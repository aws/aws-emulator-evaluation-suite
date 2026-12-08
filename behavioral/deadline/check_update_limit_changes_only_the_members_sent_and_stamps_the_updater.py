"""update-limit-changes-only-the-members-sent-and-stamps-the-updater."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-limit-changes-only-the-members-sent-and-stamps-the-updater"
GROUP = "limits"
SERVICES = ["deadline"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed_until(dl, farm_id: str, limit_id: str, want: dict, budget_s: float) -> dict:
    """The limit's ListLimits summary once it carries every ``want`` value, or the last one seen."""
    deadline = time.monotonic() + budget_s
    while True:
        summary = {}
        for page in dl.get_paginator("list_limits").paginate(farmId=farm_id):
            for item in page["limits"]:
                if item["limitId"] == limit_id:
                    summary = item
        if all(summary.get(k) == v for k, v in want.items()) or time.monotonic() > deadline:
            return summary
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateLimit replaces exactly the members it is sent: an omitted member keeps its value, -1
    lifts the cap, and Get and List both read the change with updatedAt and updatedBy set.
    """
    dl = ctx.client("deadline")
    farm_name = ctx.unique_name("sim2real-behav-farm-")
    farm_id = dl.create_farm(
        displayName=farm_name, description="limit update target", tags={"sim2real": CHECK}
    )["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))

    first_name = ctx.unique_name("sim2real-behav-limit-")
    limit_id = dl.create_limit(
        farmId=farm_id,
        displayName=first_name,
        amountRequirementName="amount.renderSeat",
        maxCount=3,
        description="three seats",
    )["limitId"]
    ctx.on_cleanup(
        _teardown(
            lambda: dl.delete_limit(farmId=farm_id, limitId=limit_id), "ResourceNotFoundException"
        )
    )
    created = dl.get_limit(farmId=farm_id, limitId=limit_id)
    assert created.get("updatedAt") is None and created.get("updatedBy") is None, (
        f"a never-updated limit reads updatedAt={created.get('updatedAt')!r} "
        f"updatedBy={created.get('updatedBy')!r}"
    )

    second_name = ctx.unique_name("sim2real-behav-limit-")
    dl.update_limit(
        farmId=farm_id, limitId=limit_id, displayName=second_name, description="no cap", maxCount=-1
    )
    after_full = dl.get_limit(farmId=farm_id, limitId=limit_id)
    got = {k: after_full.get(k) for k in ("displayName", "description", "maxCount")}
    assert got == {"displayName": second_name, "description": "no cap", "maxCount": -1}, (
        f"after a full update GetLimit read {got!r}"
    )
    assert after_full["amountRequirementName"] == "amount.renderSeat", (
        f"amountRequirementName changed to {after_full['amountRequirementName']!r}"
    )
    assert after_full["currentCount"] == 0, f"currentCount is {after_full['currentCount']!r}"
    assert after_full.get("updatedBy") == created["createdBy"], (
        "updatedBy does not name the principal that created the limit and updated it: "
        f"{bool(after_full.get('updatedBy'))!r} present"
    )
    assert after_full.get("updatedAt") is not None, "updatedAt is absent after UpdateLimit"
    assert after_full["updatedAt"] >= created["createdAt"], (
        f"updatedAt {after_full['updatedAt']!r} precedes createdAt {created['createdAt']!r}"
    )
    assert after_full["createdAt"] == created["createdAt"], "createdAt moved on update"

    dl.update_limit(farmId=farm_id, limitId=limit_id, maxCount=7)
    after_partial = dl.get_limit(farmId=farm_id, limitId=limit_id)
    got = {k: after_partial.get(k) for k in ("displayName", "description", "maxCount")}
    assert got == {"displayName": second_name, "description": "no cap", "maxCount": 7}, (
        f"an update sending only maxCount left GetLimit reading {got!r}"
    )

    want = {"displayName": second_name, "maxCount": 7}
    summary = _listed_until(dl, farm_id, limit_id, want, 60.0)
    assert {k: summary.get(k) for k in want} == want, (
        f"ListLimits summary reads {({k: summary.get(k) for k in want})!r}, expected {want!r}"
    )
    assert summary.get("updatedBy") == created["createdBy"], "ListLimits carries no updatedBy"
    assert summary.get("updatedAt") is not None, "ListLimits carries no updatedAt"
    assert summary["updatedAt"] >= created["createdAt"], (
        f"ListLimits updatedAt {summary['updatedAt']!r} precedes createdAt {created['createdAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
