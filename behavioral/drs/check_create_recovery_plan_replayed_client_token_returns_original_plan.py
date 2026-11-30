"""create-recovery-plan-replayed-client-token-returns-original-plan."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-recovery-plan-replayed-client-token-returns-original-plan"
GROUP = "idempotency"
SERVICES = ["drs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _plans_named(drs, name: str, *, attempts: int = 10) -> list[dict]:
    """Plans named ``name`` across all pages, read until the listing shows at least one."""
    for attempt in range(attempts):
        found = []
        for page in drs.get_paginator("list_recovery_plans").paginate():
            found.extend(p for p in page["recoveryPlans"] if p["name"] == name)
        if found:
            return found
        time.sleep(min(2.0, 0.5 * (attempt + 1)))
    raise AssertionError(f"ListRecoveryPlans never listed the plan named {name!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "requires:drs-initialized")
def run(ctx) -> None:
    """Replaying CreateRecoveryPlan with the same clientToken and parameters returns the plan the
    first call minted, same ARN and creation time, and the Region holds one plan by that name.
    """
    drs = ctx.client("drs")
    name = ctx.unique_name("sim2real-behav-drs-idem-")
    token = ctx.unique_name("idem-")
    request = {"name": name, "description": "replayed create", "clientToken": token,
               "tags": {"sim2real": CHECK}}

    first = drs.create_recovery_plan(**request)["recoveryPlan"]
    plan_arn = first["recoveryPlanArn"]
    ctx.on_cleanup(_teardown(lambda: drs.delete_recovery_plan(recoveryPlanArn=plan_arn),
                             "ResourceNotFoundException"))

    replay = drs.create_recovery_plan(**request)["recoveryPlan"]
    if replay["recoveryPlanArn"] != plan_arn:
        extra = replay["recoveryPlanArn"]
        ctx.on_cleanup(_teardown(lambda: drs.delete_recovery_plan(recoveryPlanArn=extra),
                                 "ResourceNotFoundException"))
    assert replay["recoveryPlanArn"] == plan_arn, (
        "the replayed create must return the plan the first create minted, "
        f"got a second plan id of {len(replay['recoveryPlanArn'].rsplit('/', 1)[-1])} characters"
    )
    assert replay["createdAt"] == first["createdAt"], (
        f"the replay reported createdAt {replay['createdAt']!r}, "
        f"expected the original {first['createdAt']!r}"
    )

    stored = drs.get_recovery_plan(recoveryPlanArn=plan_arn)["recoveryPlan"]
    assert (stored["name"], stored.get("description"), stored["status"]) == (
        name, "replayed create", "ACTIVE"), (
        f"the plan read back as {(stored['name'], stored.get('description'), stored['status'])!r}"
    )

    named = _plans_named(drs, name)
    assert [p["recoveryPlanArn"] for p in named] == [plan_arn], (
        f"ListRecoveryPlans holds {len(named)} plan(s) named {name!r}; "
        "two creates with one clientToken must leave exactly the first"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
