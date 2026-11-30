"""deploy-cfn-stack-tag-update-retags-queue-but-leaves-queueinlinepolicy-unupdated."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-stack-tag-update-retags-queue-but-leaves-queueinlinepolicy-unupdated"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _await_terminal(cfn, stack_id: str, budget_s: float = 360.0) -> str:
    stop = time.monotonic() + budget_s
    current = None
    while time.monotonic() < stop:
        current = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if current in _TERMINAL:
            return current
        time.sleep(4)
    raise AssertionError(f"stack did not reach a terminal status in {budget_s}s ({current!r})")


def _delete_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    outcome = _await_terminal(cfn, stack_id)
    if outcome != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended in {outcome!r}")


def _delete_queue(sqs, url: str) -> None:
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


def _as_tag_list(mapping: dict) -> list:
    return [{"Key": k, "Value": v} for k, v in mapping.items()]


def _tags_reach(sqs, url: str, wanted: dict, budget_s: float = 60.0) -> dict:
    """Poll a queue's tags until they equal ``wanted``; return the last read."""
    stop = time.monotonic() + budget_s
    while True:
        now = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
        if now == wanted or time.monotonic() > stop:
            return now
        time.sleep(3)


def _resources_touched_by_last_update(cfn, stack_id: str) -> set:
    """Logical ids with an event after the newest user-initiated UPDATE_IN_PROGRESS of the stack."""
    events = [e for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
              for e in page["StackEvents"]]  # newest first
    touched = set()
    for event in events:
        if event["PhysicalResourceId"] == stack_id:
            if event["ResourceStatus"] == "UPDATE_IN_PROGRESS":
                return touched
            continue
        touched.add(event["LogicalResourceId"])
    raise AssertionError("the stack has no UPDATE_IN_PROGRESS event to bound the update")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing only a stack's tags updates the queue the stack owns in place with the new tags,
    while the non-taggable QueueInlinePolicy gets no update event, keeps its timestamp and its
    target queue keeps its own tags and the same policy document."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    target_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-retag-"),
                                  tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: _delete_queue(sqs, target_url))
    target_arn = sqs.get_queue_attributes(QueueUrl=target_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Sid": "OwnAccountMayReceive", "Effect": "Allow",
                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                       "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage"],
                       "Resource": target_arn}],
    }
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Access": {"Type": "AWS::SQS::QueueInlinePolicy",
                       "Properties": {"Queue": target_url, "PolicyDocument": policy}},
            "Owned": {"Type": "AWS::SQS::Queue", "Properties": {"VisibilityTimeout": 45}},
        },
    })
    first = {"sim2real": CHECK, "release": "blue"}
    second = {"sim2real": CHECK, "release": "green"}

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-retag-stk-"),
                                TemplateBody=body, Tags=_as_tag_list(first))["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))
    assert _await_terminal(cfn, stack_id) == "CREATE_COMPLETE", "the stack must deploy"

    owned_url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Owned")[
        "StackResourceDetail"]["PhysicalResourceId"]
    seen = _tags_reach(sqs, owned_url, first)
    assert seen == first, f"the owned queue must start with tags {first!r}; it has {seen!r}"
    access_before = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Access")[
        "StackResourceDetail"]["LastUpdatedTimestamp"]

    cfn.update_stack(StackName=stack_id, UsePreviousTemplate=True, Tags=_as_tag_list(second))
    outcome = _await_terminal(cfn, stack_id)
    assert outcome == "UPDATE_COMPLETE", f"a tag-only stack update ended in {outcome!r}"

    touched = _resources_touched_by_last_update(cfn, stack_id)
    assert touched == {"Owned"}, (
        f"only the taggable queue may be updated by a tag change; events named {sorted(touched)!r}")

    access = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Access")[
        "StackResourceDetail"]
    assert access["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the inline policy must not be updated; it reads {access['ResourceStatus']!r}")
    assert access["LastUpdatedTimestamp"] == access_before, (
        "the inline policy's LastUpdatedTimestamp moved across a tag-only update: "
        f"{access_before!r} -> {access['LastUpdatedTimestamp']!r}")

    retagged = _tags_reach(sqs, owned_url, second)
    assert retagged == second, f"the owned queue must now carry {second!r}; it has {retagged!r}"
    still_owned = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Owned")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert still_owned == owned_url, "the tag change must update the owned queue in place"

    target_tags = sqs.list_queue_tags(QueueUrl=target_url).get("Tags", {})
    assert target_tags == {"sim2real": CHECK}, (
        f"the policy's target queue must keep only its own tag; it carries {target_tags!r}")
    attached = sqs.get_queue_attributes(QueueUrl=target_url, AttributeNames=["Policy"])[
        "Attributes"].get("Policy")
    assert attached is not None and json.loads(attached) == policy, (
        f"the target queue's policy must be the template document still; it is {attached!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
