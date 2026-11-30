"""deploy-stack-group-omits-schedule-group-lists-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-group-omits-schedule-group-lists-queue"
GROUP = "deploy"
SERVICES = ["cloudformation", "resource-groups", "scheduler", "sqs"]

_TERMINAL_CREATE = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template(sg_name: str, queue_name: str) -> str:
    tag = [{"Key": "sim2real", "Value": CHECK}]
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Schedules": {
                    "Type": "AWS::Scheduler::ScheduleGroup",
                    "Properties": {"Name": sg_name, "Tags": tag},
                },
                "Inbox": {
                    "Type": "AWS::SQS::Queue",
                    "Properties": {"QueueName": queue_name, "Tags": tag},
                },
            },
        }
    )


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE, so nothing it made outlives the check."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 240
    while True:
        status = _stack_status(cfn, stack_id)
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack deletion ended at {status!r}")
        time.sleep(2)


def _members(rg, group: str) -> set:
    pages = rg.get_paginator("list_group_resources").paginate(Group=group)
    return {
        (r["Identifier"]["ResourceArn"], r["Identifier"]["ResourceType"])
        for page in pages
        for r in page["Resources"]
    }


@tags(
    "axis:negative-delivery", "cap:c1", "concern:deploy", "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A CloudFormation stack-based group lists the stack's queue but never its schedule group,
    which the stack does hold: schedule groups are not members of stack-based groups.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/supported-resources.html
    """
    cfn = ctx.client("cloudformation")
    rg = ctx.client("resource-groups")
    sched = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    sg_name = ctx.unique_name("sim2real-xsvc-sg-")
    queue_name = ctx.unique_name("sim2real-xsvc-q-")
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-stack-"),
        TemplateBody=_template(sg_name, queue_name),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))

    deadline = time.monotonic() + 240
    while True:
        status = _stack_status(cfn, stack_id)
        if status in _TERMINAL_CREATE or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "CREATE_COMPLETE", f"the stack ended at {status!r}"

    types = {
        r["ResourceType"]
        for page in cfn.get_paginator("list_stack_resources").paginate(StackName=stack_id)
        for r in page["StackResourceSummaries"]
    }
    assert types == {"AWS::Scheduler::ScheduleGroup", "AWS::SQS::Queue"}, (
        f"the stack holds resource types {sorted(types)!r}"
    )
    sg_arn = sched.get_schedule_group(Name=sg_name)["Arn"]
    queue_url = sqs.get_queue_url(QueueName=queue_name)["QueueUrl"]
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]

    group = ctx.unique_name("sim2real-xsvc-rg-")
    rg.create_group(
        Name=group,
        ResourceQuery={
            "Type": "CLOUDFORMATION_STACK_1_0",
            "Query": json.dumps(
                {"ResourceTypeFilters": ["AWS::AllSupported"], "StackIdentifier": stack_id}
            ),
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: rg.delete_group(Group=group), "NotFoundException"))

    # The queue, from the same stack, is the control: once it is listed the stack has been read.
    deadline = time.monotonic() + 120
    while True:
        members = _members(rg, group)
        if (queue_arn, "AWS::SQS::Queue") in members or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert members == {(queue_arn, "AWS::SQS::Queue")}, (
        f"the stack-based group should list only the queue; it lists {sorted(t for _, t in members)!r}, "
        f"schedule group included: {any(a == sg_arn for a, _ in members)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
