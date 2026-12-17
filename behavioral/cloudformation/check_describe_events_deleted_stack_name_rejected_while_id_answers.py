"""describe-events-deleted-stack-name-rejected-while-id-answers."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-events-deleted-stack-name-rejected-while-id-answers"
GROUP = "stack-events"
SERVICES = ["cloudformation"]

_BODY = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Token": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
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


def _rows(cfn, stack: str) -> set:
    """(LogicalResourceId, ResourceStatus) of every resource event, plus each operation's type."""
    rows: set = set()
    for page in cfn.get_paginator("describe_events").paginate(StackName=stack):
        for e in page["OperationEvents"]:
            if e.get("ResourceStatus"):
                rows.add((e.get("LogicalResourceId"), e["ResourceStatus"]))
            if e.get("OperationType"):
                rows.add(("operation", e["OperationType"]))
    return rows


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a stack is deleted, DescribeEvents by its name is refused as a stack that does not
    exist, while its StackId still returns the create and delete operations' events.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeEvents.html
    """
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-evd-")

    ctx.on_cleanup(lambda: _remove_stack(cfn, name))
    stack_id = cfn.create_stack(
        StackName=name, TemplateBody=_BODY, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["StackId"]
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 100}
    )

    live = _rows(cfn, name)
    assert ("Token", "CREATE_COMPLETE") in live, (
        f"before deletion the name must return the stack's events; got {sorted(live)!r}"
    )

    cfn.delete_stack(StackName=name)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    code, message = _refusal(lambda: cfn.describe_events(StackName=name))
    assert code == "ValidationError", (
        f"a deleted stack's name must be refused with ValidationError; got {code!r}"
    )
    assert message.startswith("Stack: ") and message.endswith(" does not exist"), (
        f"a deleted stack's name must be refused as 'Stack: <name> does not exist'; "
        f"got {message!r}"
    )
    assert message[len("Stack: "):-len(" does not exist")] == name, (
        "the refusal must name the requested stack between its fixed parts"
    )

    wanted = {("operation", "CREATE_STACK"), ("operation", "DELETE_STACK"),
              ("Token", "CREATE_COMPLETE"), ("Token", "DELETE_COMPLETE"), (name, "DELETE_COMPLETE")}
    deadline = time.monotonic() + 60
    while True:
        by_id = _rows(cfn, stack_id)
        if wanted <= by_id or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert wanted <= by_id, (
        f"the deleted stack's StackId must still return its create and delete events; missing "
        f"{sorted(wanted - by_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
