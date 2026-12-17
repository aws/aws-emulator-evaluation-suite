"""describe-events-operation-id-of-another-stack-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-events-operation-id-of-another-stack-rejected"
GROUP = "stack-events"
SERVICES = ["cloudformation"]

_BODY = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})


def _remove_stack(cfn, name: str) -> None:
    """Delete by name and wait; a name that no longer resolves counts as deleted."""
    cfn.delete_stack(StackName=name)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success is itself a failure of the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call answered {answer!r}")


def _events(cfn, **kwargs) -> list:
    out: list = []
    for page in cfn.get_paginator("describe_events").paginate(**kwargs):
        out.extend(page["OperationEvents"])
    return out


def _create_op(cfn, name: str) -> tuple:
    """(StackId, CREATE_STACK OperationId) once the stack has created."""
    deadline = time.monotonic() + 300
    while True:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
        if not stack["StackStatus"].endswith("IN_PROGRESS") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert stack.get("StackStatus") == "CREATE_COMPLETE", (
        f"stack {name} settled at {stack.get('StackStatus')!r}, expected 'CREATE_COMPLETE'"
    )
    ops = [o["OperationId"] for o in stack.get("LastOperations", [])
           if o.get("OperationType") == "CREATE_STACK"]
    assert len(ops) == 1, f"expected one CREATE_STACK operation, got {stack.get('LastOperations')!r}"
    return stack["StackId"], ops[0]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeEvents refuses an OperationId paired with a stack that never ran it, while the same id
    under its own stack, or alone, returns that operation's events.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeEvents.html
    """
    cfn = ctx.client("cloudformation")
    first = ctx.unique_name("sim2real-evo-a-")
    second = ctx.unique_name("sim2real-evo-b-")
    for name in (first, second):
        ctx.on_cleanup(lambda n=name: _remove_stack(cfn, n))
        cfn.create_stack(
            StackName=name, TemplateBody=_BODY, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )
    first_id, first_op = _create_op(cfn, first)
    second_id, second_op = _create_op(cfn, second)
    assert first_op != second_op, "two stacks' creates must carry distinct OperationIds"

    code, message = _refusal(lambda: cfn.describe_events(StackName=first, OperationId=second_op))
    assert code == "ValidationError", (
        f"another stack's OperationId must be refused with ValidationError; got {code!r}"
    )
    assert message == "Operation ID does not exist for Stack.", (
        f"unexpected message for a foreign OperationId: {message!r}"
    )

    own = _events(cfn, StackName=second, OperationId=second_op)
    assert own, "the OperationId under its own stack must return that operation's events"
    assert {e["StackId"] for e in own} == {second_id}, (
        f"events of the second stack's create must all carry its StackId; "
        f"{sum(e['StackId'] != second_id for e in own)} of {len(own)} carry another"
    )
    assert {e["OperationId"] for e in own} == {second_op}, (
        "every event read by OperationId must belong to that operation"
    )
    alone = _events(cfn, OperationId=second_op)
    assert {e["EventId"] for e in alone} == {e["EventId"] for e in own}, (
        f"the OperationId alone must return the same {len(own)} events as with its stack; got "
        f"{len(alone)}"
    )

    neighbour = _events(cfn, StackName=first, OperationId=first_op)
    assert neighbour and {e["StackId"] for e in neighbour} == {first_id}, (
        f"the first stack's own OperationId must return its events; got {len(neighbour)} event(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
