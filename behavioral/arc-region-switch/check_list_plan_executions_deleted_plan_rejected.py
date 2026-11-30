"""list-plan-executions-deleted-plan-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_ARN = r"arn:aws[a-zA-Z-]*:arc-region-switch::{account}:plan/{name}:[a-z0-9]{{6}}"

CHECK = "list-plan-executions-deleted-plan-rejected"
GROUP = "lifecycle"
SERVICES = ["arc-region-switch"]


def _tolerant(fn, *missing: str):
    """Teardown calling ``fn``; any code but the resource's not-found ones propagates."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _error_of(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call should have been refused, it answered {answer!r}")


def _listing(arc, arn: str) -> list:
    out = []
    for page in arc.get_paginator("list_plan_executions").paginate(planArn=arn):
        out.extend(page["items"])
    return out


def _listing_or_refusal(arc, arn: str):
    try:
        return _listing(arc, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return exc
        raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListPlanExecutions answers an empty list for a live plan with no runs, and refuses the same
    request as not found once the plan is deleted.
    """
    arc = ctx.client("arc-region-switch")
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-rsw-lst-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "arc-region-switch.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerant(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    here = ctx.region
    # A plan names two Regions; the second is plan metadata only and is never called.
    peer = "us-east-1" if here != "us-east-1" else "us-west-2"
    plan_name = ctx.unique_name("sim2real-lst-")[:32].rstrip("-")
    plan_arn = arc.create_plan(
        name=plan_name,
        regions=[peer, here],
        recoveryApproach="activePassive",
        primaryRegion=peer,
        executionRole=role_arn,
        workflows=[{
            "workflowTargetAction": "activate",
            "steps": [{
                "name": "SignOff",
                "executionBlockType": "ManualApproval",
                "executionBlockConfiguration": {
                    "executionApprovalConfig": {"approvalRole": role_arn, "timeoutMinutes": 30}
                },
            }],
        }],
        tags={"sim2real": CHECK},
    )["plan"]["arn"]
    ctx.on_cleanup(_tolerant(lambda: arc.delete_plan(arn=plan_arn), "ResourceNotFoundException"))
    assert re.fullmatch(_ARN.format(account=ctx.account, name=re.escape(plan_name)), plan_arn), (
        "CreatePlan should return the ARN of the named plan in this account"
    )
    arn_like = _ARN.format(account=ctx.account, name=r"[a-zA-Z0-9-]+")

    # The plan reaches the Region's execution store with a lag: poll until the listing answers.
    deadline = time.monotonic() + 90
    while True:
        live = _listing_or_refusal(arc, plan_arn)
        if not isinstance(live, ClientError) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert live == [], f"a plan that never ran should list no executions, got {live!r}"

    arc.delete_plan(arn=plan_arn)

    # The deletion reaches the Region with a lag too: poll until the listing is refused.
    deadline = time.monotonic() + 90
    while True:
        after = _listing_or_refusal(arc, plan_arn)
        if isinstance(after, ClientError) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert isinstance(after, ClientError), f"the deleted plan still lists executions: {after!r}"

    for op, call in (("ListPlanExecutions", lambda: arc.list_plan_executions(planArn=plan_arn)),
                     ("GetPlan", lambda: arc.get_plan(arn=plan_arn))):
        code, message = _error_of(call)
        # The ARN in the message is graded by its shape, the rest of the message exactly.
        shaped = (code, re.sub(arn_like, "<plan-arn>", message))
        assert shaped == ("ResourceNotFoundException", "Plan not found for ARN: <plan-arn>"), (
            f"{op} on the deleted plan gave {shaped!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
