"""list-plans-in-region-tracks-plan-lifecycle."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_ARN = r"arn:aws[a-zA-Z-]*:arc-region-switch::{account}:plan/{name}:[a-z0-9]{{6}}"

CHECK = "list-plans-in-region-tracks-plan-lifecycle"
GROUP = "lifecycle"
SERVICES = ["arc-region-switch"]


def _ignore_missing(fn, *missing: str):
    """Teardown running ``fn``; only the resource's own not-found codes are swallowed."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _regional_plans(arc) -> dict:
    """Every plan ListPlansInRegion returns, keyed by ARN, across all pages."""
    found, token = {}, None
    for _ in range(50):
        page = arc.list_plans_in_region(**({"nextToken": token} if token else {}))
        found.update({p["arn"]: p for p in page.get("plans", [])})
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListPlansInRegion kept returning a nextToken after 50 pages")


def _wait(read, ok, budget_s: float, goal: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{goal} not reached in {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListPlansInRegion lists a new plan with the name, Regions and approach it was created with,
    and stops listing it once the plan is deleted.
    """
    arc = ctx.client("arc-region-switch")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-rsw-lpr-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "arc-region-switch.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    local = ctx.region
    # A plan names two Regions; the second is plan metadata only and is never called.
    remote = "us-east-1" if local != "us-east-1" else "us-west-2"
    name = ctx.unique_name("sim2real-lpr-")[:32].rstrip("-")
    plan_arn = arc.create_plan(
        name=name,
        regions=[remote, local],
        recoveryApproach="activePassive",
        primaryRegion=remote,
        executionRole=role_arn,
        workflows=[{
            "workflowTargetAction": "activate",
            "steps": [{
                "name": "Nod",
                "executionBlockType": "ManualApproval",
                "executionBlockConfiguration": {
                    "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 15}
                },
            }],
        }],
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(_ignore_missing(lambda: arc.delete_plan(arn=plan_arn), "ResourceNotFoundException"))
    assert re.fullmatch(_ARN.format(account=ctx.account, name=re.escape(name)), plan_arn), (
        "CreatePlan should return the ARN of the named plan in this account"
    )

    listed = _wait(lambda: _regional_plans(arc), lambda m: plan_arn in m, 90,
                   "the new plan in the Region's listing")[plan_arn]
    shown = (listed["name"], sorted(listed["regions"]), listed["recoveryApproach"],
             listed.get("primaryRegion"), listed["executionRole"] == role_arn)
    assert shown == (name, sorted([remote, local]), "activePassive", remote, True), (
        f"the regional listing should echo the plan as created, it showed "
        f"(name, regions, approach, primary, own role)={shown!r}"
    )

    arc.delete_plan(arn=plan_arn)
    _wait(lambda: _regional_plans(arc), lambda m: plan_arn not in m, 90,
          "the deleted plan to leave the Region's listing")
    try:
        leftover = arc.get_plan_in_region(arn=plan_arn)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"GetPlanInRegion still reads the delisted plan: {leftover!r}")
    # The ARN in the message is graded by its shape, the rest of the message exactly.
    any_arn = _ARN.format(account=ctx.account, name=r"[a-zA-Z0-9-]+")
    shaped = (err[0], re.sub(any_arn, "<plan-arn>", err[1]))
    assert shaped == ("ResourceNotFoundException", "Plan not found for ARN: <plan-arn>"), (
        f"reading the delisted plan in its Region gave {shaped!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
