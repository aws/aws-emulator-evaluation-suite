"""describe-events-bare-change-set-name-without-stack-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-events-bare-change-set-name-without-stack-rejected"
GROUP = "stack-events"
SERVICES = ["cloudformation"]

_BODY = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Pending": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})


def _remove_stack(cfn, name: str) -> None:
    """Delete by name and wait; deleting a REVIEW_IN_PROGRESS stack also deletes its change sets."""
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


def _event_ids(cfn, **kwargs) -> set:
    ids: set = set()
    for page in cfn.get_paginator("describe_events").paginate(**kwargs):
        ids.update(e["EventId"] for e in page["OperationEvents"])
    return ids


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeEvents refuses a change set given by bare name with no StackName; the same name with
    its stack, and the change set's ARN alone, both return the change set's events.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeEvents.html
    """
    cfn = ctx.client("cloudformation")
    stack = ctx.unique_name("sim2real-evc-")
    change_set = ctx.unique_name("sim2real-evc-cs-")

    ctx.on_cleanup(lambda: _remove_stack(cfn, stack))
    created = cfn.create_change_set(
        StackName=stack, ChangeSetName=change_set, ChangeSetType="CREATE",
        TemplateBody=_BODY, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["Id"]
    cfn.get_waiter("change_set_create_complete").wait(
        StackName=stack, ChangeSetName=change_set, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    described = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
    assert described["ChangeSetId"] == arn, "DescribeChangeSet by name must resolve to the created ARN"

    code, message = _refusal(lambda: cfn.describe_events(ChangeSetName=change_set))
    assert code == "ValidationError", (
        f"a bare change set name with no StackName must be ValidationError; got {code!r}"
    )
    assert message == "StackName must be specified if ChangeSetName is not specified as an ARN.", (
        f"unexpected message for a bare change set name: {message!r}"
    )

    by_name = _event_ids(cfn, StackName=stack, ChangeSetName=change_set)
    assert by_name, "the change set's name with its StackName must return its events"
    by_arn = _event_ids(cfn, ChangeSetName=arn)
    assert by_arn == by_name, (
        f"the change set ARN alone must return the same {len(by_name)} events as name plus stack; "
        f"got {len(by_arn)}, {len(by_arn & by_name)} shared"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
