"""deploy-unrecognized-scheduler-resource-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-unrecognized-scheduler-resource-type-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "scheduler"]


def _body(group: str, resource_type: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {
                "Type": resource_type,
                "Properties": {"Name": group, "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            },
        },
    })


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and poll until CloudFormation no longer knows it."""
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    deadline = time.monotonic() + 50
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack {stack!r} did not delete within 50 s: {status!r}")
        time.sleep(2)


def _launch(cfn, stack: str, body: str) -> str:
    return cfn.create_stack(
        StackName=stack, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]


def _error(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """CreateStack refuses a template whose resource names a type the AWS::Scheduler namespace does
    not register, creating no stack and no group; the registered ScheduleGroup type deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/AWS_Scheduler.html
    """
    cfn = ctx.client("cloudformation")
    scheduler = ctx.client("scheduler")
    stack = ctx.unique_name("sim2real-xsvc-sgty-")
    group = ctx.unique_name("sim2real-xsvc-sgty-")

    ctx.on_cleanup(lambda s=stack: _remove_stack(cfn, s))
    got = _error(lambda: _launch(cfn, stack, _body(group, "AWS::Scheduler::Group")))
    want = (
        "ValidationError",
        "Template format error: Unrecognized resource types: [AWS::Scheduler::Group]",
    )
    assert got == want, f"an unregistered Scheduler type answered {got!r}, expected {want!r}"
    no_stack = _error(lambda: cfn.describe_stacks(StackName=stack))
    assert no_stack == ("ValidationError", f"Stack with id {stack} does not exist"), (
        f"after the refusal the stack read answered {no_stack!r}"
    )
    unmade = _error(lambda: scheduler.get_schedule_group(Name=group))
    assert unmade == ("ResourceNotFoundException", f"Schedule group {group} does not exist."), (
        f"after the refusal the group read answered {unmade!r}"
    )

    _launch(cfn, stack, _body(group, "AWS::Scheduler::ScheduleGroup"))
    deadline = time.monotonic() + 240
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after 240 s")
        time.sleep(2)
    assert status == "CREATE_COMPLETE", f"the registered type's stack ended {status!r}"
    made = scheduler.get_schedule_group(Name=group)
    assert (made["Name"], made["State"]) == (group, "ACTIVE"), (
        f"the deployed group reads {made['Name']!r}/{made['State']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
