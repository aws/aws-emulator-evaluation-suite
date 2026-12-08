"""rollback-stack-reusing-the-create-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rollback-stack-reusing-the-create-token-rejected"
GROUP = "rollback"
SERVICES = ["cloudformation"]

# An unsignalled wait condition fails the create once its timeout passes; with rollback disabled
# the stack then rests in CREATE_FAILED, the state RollbackStack acts on.
_TEMPLATE = json.dumps({
    "Resources": {
        "Gate": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
        "Hold": {
            "Type": "AWS::CloudFormation::WaitCondition",
            "Properties": {"Handle": {"Ref": "Gate"}, "Timeout": "5"},
        },
    }
})
_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_FAILED",
    "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
}


def _wait_left(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, held under the run's remaining time with a 10 s floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(10.0, min(cap_s, left - 20.0))


def _settle(ctx, cfn, stack_id: str, cap_s: float = 240.0) -> str:
    """Poll the stack until it rests in a settled status; return that status."""
    deadline = time.monotonic() + _wait_left(ctx, cap_s)
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() >= deadline:
            raise AssertionError(f"stack still {status!r} when the wait ended")
        time.sleep(2)


def _refusal(fn):
    """(code, message, HTTP status) of the ClientError fn raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack by id and wait until it reads DELETE_COMPLETE."""
    if cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    status = _settle(ctx, cfn, stack_id, cap_s=120.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended in {status!r}")


def _tokens_in_events(cfn, stack_id: str) -> set:
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return {e.get("ClientRequestToken") for p in pages for e in p["StackEvents"]}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RollbackStack sent with the token that created the stack is refused with
    TokenAlreadyExistsException and leaves CREATE_FAILED untouched; a fresh token then rolls back."""
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-cfn-rbtok-")
    create_token = ctx.unique_name("crt-")
    fresh_token = ctx.unique_name("rbk-")

    stack_id = cfn.create_stack(
        StackName=name, TemplateBody=_TEMPLATE, DisableRollback=True,
        ClientRequestToken=create_token, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(ctx, cfn, sid))
    prefix = f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:stack/{name}/"
    assert stack_id.startswith(prefix), f"StackId {stack_id!r} does not start with {prefix!r}"

    parked = _settle(ctx, cfn, stack_id)
    assert parked == "CREATE_FAILED", f"with rollback disabled the create rested in {parked!r}"
    gate = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Gate")
    assert gate["StackResourceDetail"]["ResourceStatus"] == "CREATE_COMPLETE", gate

    got = _refusal(lambda: cfn.rollback_stack(StackName=stack_id, ClientRequestToken=create_token))
    expected = (
        "TokenAlreadyExistsException",
        f"The client request token {create_token} has already been used for this stack. "
        "Retry the request with a different client request token",
        400,
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"

    after = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert after == "CREATE_FAILED", f"the refused rollback moved the stack to {after!r}"
    assert fresh_token not in _tokens_in_events(cfn, stack_id), "events name a token never sent"

    answer = cfn.rollback_stack(StackName=stack_id, ClientRequestToken=fresh_token)
    assert answer["StackId"] == stack_id, f"RollbackStack answered StackId {answer['StackId']!r}"
    final = _settle(ctx, cfn, stack_id)
    assert final == "ROLLBACK_COMPLETE", f"the accepted rollback ended in {final!r}"
    tokens = _tokens_in_events(cfn, stack_id)
    assert {create_token, fresh_token} <= tokens, f"stack events carry tokens {sorted(map(str, tokens))!r}"
    gate_after = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Gate")
    assert gate_after["StackResourceDetail"]["ResourceStatus"] == "DELETE_COMPLETE", gate_after


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
