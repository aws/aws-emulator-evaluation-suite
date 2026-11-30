"""parallel-branch-failed-catcher-matches-only-its-own-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parallel-branch-failed-catcher-matches-only-its-own-name"
GROUP = "errors"
SERVICES = ["stepfunctions"]

_RESERVED = "States.BranchFailed"
_OWN = "Shipment.Refused"
_RESERVED_CAUSE = "the courier branch gave up"
_OWN_CAUSE = "the courier refused the parcel"


def _machine() -> dict:
    """One Parallel whose branch raises either name; its first catcher names States.BranchFailed."""
    branch = {
        "StartAt": "Pick",
        "States": {
            "Pick": {
                "Type": "Choice",
                "Choices": [{"Variable": "$.raise", "StringEquals": "reserved",
                             "Next": "GiveUp"}],
                "Default": "Refuse",
            },
            "GiveUp": {"Type": "Fail", "Error": _RESERVED, "Cause": _RESERVED_CAUSE},
            "Refuse": {"Type": "Fail", "Error": _OWN, "Cause": _OWN_CAUSE},
        },
    }
    return {
        "StartAt": "Courier",
        "States": {
            "Courier": {
                "Type": "Parallel",
                "Branches": [branch],
                "Catch": [
                    {"ErrorEquals": [_RESERVED], "ResultPath": "$.fault", "Next": "ByBranchFailed"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "ByAll"},
                ],
                "End": True,
            },
            "ByBranchFailed": {"Type": "Pass", "Result": "branch-failed-catcher",
                               "ResultPath": "$.route", "End": True},
            "ByAll": {"Type": "Pass", "Result": "all-catcher", "ResultPath": "$.route",
                      "End": True},
        },
    }


def _gone(fn, code):
    """True once ``fn`` raises ``code``; any other error propagates."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == code:
            return True
        raise
    return False


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-sfn-bf-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _make_machine(ctx, sfn, role_arn) -> str:
    name = ctx.unique_name("sim2real-sfn-bf-")
    arn = None
    for attempt in range(8):
        try:
            arn = sfn.create_state_machine(
                name=name, roleArn=role_arn, definition=json.dumps(_machine()),
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role can take a few seconds before Step Functions may assume it.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 * (attempt + 1), 8))

    def _drop():
        if _gone(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist"):
            return
        # With no open execution, DELETING means the delete is final.
        for _ in range(15):
            try:
                if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                    return
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                    return
                raise
            time.sleep(1)
        raise AssertionError("the state machine was still present after its delete")

    ctx.on_cleanup(_drop)
    return arn


def _finish(ctx, sfn, machine_arn, payload) -> dict:
    exe = sfn.start_execution(stateMachineArn=machine_arn, input=json.dumps(payload))["executionArn"]
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 240.0) - 60.0)
    while True:
        desc = sfn.describe_execution(executionArn=exe)
        if desc["status"] != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"execution for {payload!r} still RUNNING at the deadline")
        time.sleep(1)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A Parallel's States.BranchFailed catcher catches a branch that raises that name, but a branch
    failing with its own error passes it by: the Parallel reports the branch's error, not a wildcard.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/concepts-error-handling.html
    """
    sfn = ctx.client("stepfunctions")
    machine_arn = _make_machine(ctx, sfn, _make_role(ctx))

    reserved = _finish(ctx, sfn, machine_arn, {"raise": "reserved"})
    assert reserved["status"] == "SUCCEEDED", (
        f"a branch raising {_RESERVED} under a catcher for it ended {reserved['status']!r} "
        f"({reserved.get('error')!r}), expected SUCCEEDED through the catcher"
    )
    out = json.loads(reserved["output"])
    assert out.get("route") == "branch-failed-catcher", (
        f"the reserved-name failure was routed to {out.get('route')!r}, expected the "
        f"{_RESERVED} catcher"
    )
    assert out.get("fault") == {"Error": _RESERVED, "Cause": _RESERVED_CAUSE}, (
        f"the caught fault reads {out.get('fault')!r}, expected the branch's own Error and Cause"
    )

    own = _finish(ctx, sfn, machine_arn, {"raise": "own"})
    assert own["status"] == "SUCCEEDED", (
        f"a branch raising {_OWN} ended {own['status']!r} ({own.get('error')!r}), expected "
        f"SUCCEEDED through States.ALL"
    )
    out = json.loads(own["output"])
    assert out.get("route") == "all-catcher", (
        f"a branch failing with {_OWN} was routed to {out.get('route')!r}; the {_RESERVED} "
        f"catcher listed first must not match another branch error"
    )
    assert out.get("fault") == {"Error": _OWN, "Cause": _OWN_CAUSE}, (
        f"the Parallel reported {out.get('fault')!r}, expected the branch's error {_OWN!r} unchanged"
    )

    events = sfn.get_execution_history(executionArn=own["executionArn"], maxResults=100)["events"]
    kinds = [e["type"] for e in events]
    assert "ParallelStateFailed" in kinds and "ParallelStateSucceeded" not in kinds, (
        f"the caught branch failure must record ParallelStateFailed and no success: {kinds!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
