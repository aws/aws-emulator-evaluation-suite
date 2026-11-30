"""list-plans-in-region-follows-plan-updates-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-plans-in-region-follows-plan-updates-and-delete"
GROUP = "regional-listing"
SERVICES = ["arc-region-switch"]


def _regional_entry(arc, arn):
    """The plan's row in this Region's ListPlansInRegion answer, or None, across every page."""
    for page in arc.get_paginator("list_plans_in_region").paginate():
        for plan in page["plans"]:
            if plan["arn"] == arn:
                return plan
    return None


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, budget_s, what):
    """Re-read every 2 s until ``done(result)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _budget(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 45.0))


def _make_plan_role(ctx):
    """A plan execution role the Region switch service principal may assume."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ars-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "arc-region-switch.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c1", "concern:representation", "dp:api", "plane:data")


def run(ctx) -> None:
    """ListPlansInRegion, answered by the Region itself, lists a plan that includes the Region,
    converges on the plan's new version and description after UpdatePlan, and drops it once deleted;
    the deleted plan then answers ResourceNotFoundException to GetPlan and to UpdatePlan."""
    arc = ctx.client("arc-region-switch")
    role_arn = _make_plan_role(ctx)
    # A plan names two Regions; the other one is plan metadata only and is never called.
    other_region = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    name = ctx.unique_name("sim2real-ars-")[:32].rstrip("-")
    workflows = [{
        "workflowTargetAction": "activate",
        "steps": [{
            "name": "Checkpoint",
            "executionBlockType": "ManualApproval",
            "executionBlockConfiguration": {
                "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 60}
            },
        }],
    }]
    plan_arn = arc.create_plan(
        name=name,
        regions=[other_region, ctx.region],
        recoveryApproach="activePassive",
        primaryRegion=other_region,
        executionRole=role_arn,
        description="regional listing, first revision",
        workflows=workflows,
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(_teardown(lambda arn=plan_arn: arc.delete_plan(arn=arn),
                             "ResourceNotFoundException"))

    first = _wait_for(lambda: _regional_entry(arc, plan_arn), bool, _budget(ctx, 60),
                      "the plan in this Region's listing")
    seen = (first["name"], first["primaryRegion"], sorted(first["regions"]),
            first["recoveryApproach"], first.get("description"), first["executionRole"],
            first["owner"], first["version"])
    want = (name, other_region, sorted([other_region, ctx.region]), "activePassive",
            "regional listing, first revision", role_arn, ctx.account, "1")
    assert seen == want, f"the regional row read {seen!r}, expected {want!r}"

    updated = arc.update_plan(arn=plan_arn, executionRole=role_arn, workflows=workflows,
                              description="regional listing, second revision")["plan"]
    assert updated["version"] == "2", f"UpdatePlan answered version {updated['version']!r}, not '2'"
    second = _wait_for(lambda: _regional_entry(arc, plan_arn),
                       lambda p: p is not None and p["version"] == "2", _budget(ctx, 60),
                       "version 2 on the regional row")
    assert second.get("description") == "regional listing, second revision", (
        f"the regional row at version 2 kept description {second.get('description')!r}"
    )

    arc.delete_plan(arn=plan_arn)
    _wait_for(lambda: _regional_entry(arc, plan_arn), lambda p: p is None, _budget(ctx, 60),
              "the deleted plan leaving this Region's listing")

    gone = _refusal(lambda: arc.get_plan(arn=plan_arn))
    assert gone == ("ResourceNotFoundException", f"Plan not found for ARN: {plan_arn}"), (
        f"GetPlan on the deleted plan answered {gone!r}"
    )
    dead = _refusal(lambda: arc.update_plan(arn=plan_arn, executionRole=role_arn,
                                            workflows=workflows, description="after delete"))
    assert dead == ("ResourceNotFoundException", f"Plan not found for ARN: {plan_arn}"), (
        f"UpdatePlan on the deleted plan answered {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
