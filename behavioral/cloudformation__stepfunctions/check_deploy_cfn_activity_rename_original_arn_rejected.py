"""deploy-cfn-activity-rename-original-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-activity-rename-original-arn-rejected"
GROUP = "cloudformation"
SERVICES = ["cloudformation", "stepfunctions"]

_TEMPLATE = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"ActivityName": {"Type": "String"}},
    "Resources": {
        "Worker": {
            "Type": "AWS::StepFunctions::Activity",
            "Properties": {
                "Name": {"Ref": "ActivityName"},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            },
        }
    },
}


def _settle(cfn, stack):
    """Poll the stack until its status is terminal (no *_IN_PROGRESS, REVIEW_IN_PROGRESS included)."""
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(3)
    raise AssertionError(f"stack {stack} still in progress after 600 s")


def _remove_stack(cfn, stack):
    """Delete the stack and wait until it is gone; a failed delete raises."""
    try:
        cfn.delete_stack(StackName=stack)
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
            if status == "DELETE_COMPLETE":
                return
            if status == "DELETE_FAILED":
                raise AssertionError(f"stack {stack} ended DELETE_FAILED")
            time.sleep(3)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in (
            exc.response["Error"].get("Message") or ""
        ):
            return
        raise
    raise AssertionError(f"stack {stack} not deleted after 600 s")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"call was expected to be refused but returned {answer!r}")


def _activity_arn(cfn, stack):
    return cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Worker")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming a stack's activity replaces it: the stack points at a new activity under the new
    name, and the original activity ARN is refused as no longer existing.
    """
    cfn = ctx.client("cloudformation")
    sfn = ctx.client("stepfunctions")

    stack = ctx.unique_name("sim2real-xsvc-actstk-")
    first_name = ctx.unique_name("sim2real-xsvc-act-")
    second_name = ctx.unique_name("sim2real-xsvc-act-")
    body = json.dumps(_TEMPLATE)

    cfn.create_stack(
        StackName=stack,
        TemplateBody=body,
        Parameters=[{"ParameterKey": "ActivityName", "ParameterValue": first_name}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack))
    created = _settle(cfn, stack)
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"

    first_arn = _activity_arn(cfn, stack)
    first = sfn.describe_activity(activityArn=first_arn)
    assert first["name"] == first_name, f"the stack's activity is named {first['name']!r}"

    cfn.update_stack(
        StackName=stack,
        TemplateBody=body,
        Parameters=[{"ParameterKey": "ActivityName", "ParameterValue": second_name}],
    )
    updated = _settle(cfn, stack)
    assert updated == "UPDATE_COMPLETE", f"the rename update ended {updated!r}"

    second_arn = _activity_arn(cfn, stack)
    assert second_arn != first_arn, "the stack still points at the original activity after the rename"
    second = sfn.describe_activity(activityArn=second_arn)
    assert second["name"] == second_name, (
        f"the replacement activity is named {second['name']!r}, expected the new name"
    )

    got = _refusal(lambda: sfn.describe_activity(activityArn=first_arn))
    want = ("ActivityDoesNotExist", f"Activity Does Not Exist: '{first_arn}'")
    assert got == want, f"describing the original activity after the rename gave {got!r}, expected {want!r}"

    # The listing may trail the stack by a moment; poll until it shows the replacement.
    for _ in range(10):
        pages = sfn.get_paginator("list_activities").paginate()
        listed = {a["activityArn"] for page in pages for a in page["activities"]}
        if second_arn in listed and first_arn not in listed:
            break
        time.sleep(3)
    assert second_arn in listed and first_arn not in listed, (
        f"replacement listed: {second_arn in listed!r}; original still listed: {first_arn in listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
