"""deploy-cfn-repeated-tag-update-of-queueinlinepolicy-stack-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-repeated-tag-update-of-queueinlinepolicy-stack-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_STOPPED = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
            "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
            "DELETE_COMPLETE", "DELETE_FAILED"}


def _until_stopped(cfn, stack_id: str, limit_s: float = 360.0) -> str:
    cutoff = time.monotonic() + limit_s
    state = None
    while time.monotonic() < cutoff:
        state = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if state in _STOPPED:
            return state
        time.sleep(4)
    raise AssertionError(f"stack kept moving for {limit_s}s; last state {state!r}")


def _drop_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    end = _until_stopped(cfn, stack_id)
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"stack deletion stopped at {end!r}")


def _drop_queue(sqs, url: str) -> None:
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


def _rejection(fn) -> tuple:
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {reply!r}")


def _event_ids(cfn, stack_id: str) -> list:
    return [e["EventId"]
            for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
            for e in page["StackEvents"]]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack holding only a QueueInlinePolicy accepts a new set of stack tags without touching
    the policy, and sending that same tag update again is refused as having nothing to update,
    leaving the stack, its events and the queue's policy exactly as they were."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-noop-"),
                                 tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: _drop_queue(sqs, queue_url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    statement = {"Sid": "LocalReaders", "Effect": "Allow",
                 "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                 "Action": "sqs:GetQueueAttributes", "Resource": queue_arn}
    document = {"Version": "2012-10-17", "Statement": [statement]}
    template = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"OnlyPolicy": {"Type": "AWS::SQS::QueueInlinePolicy",
                                     "Properties": {"Queue": queue_url,
                                                    "PolicyDocument": document}}},
    })
    original = [{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "bronze"}]
    revised = [{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "silver"}]

    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-noop-stk-"),
                                TemplateBody=template, Tags=original)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    assert _until_stopped(cfn, stack_id) == "CREATE_COMPLETE", "the policy stack must deploy"

    # The legal neighbour: new tag values are a real stack update and are accepted.
    cfn.update_stack(StackName=stack_id, UsePreviousTemplate=True, Tags=revised)
    state = _until_stopped(cfn, stack_id)
    assert state == "UPDATE_COMPLETE", f"the tag change must be applied; the stack is {state!r}"
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    applied = sorted((t["Key"], t["Value"]) for t in stack.get("Tags", []))
    assert applied == sorted((t["Key"], t["Value"]) for t in revised), (
        f"the stack must carry the revised tags; it carries {applied!r}")
    policy_row = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="OnlyPolicy")[
        "StackResourceDetail"]
    assert policy_row["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the tag change must not update the inline policy; it reads "
        f"{policy_row['ResourceStatus']!r}")

    events_before = _event_ids(cfn, stack_id)
    updated_at = stack["LastUpdatedTime"]

    refused = _rejection(lambda: cfn.update_stack(
        StackName=stack_id, UsePreviousTemplate=True, Tags=revised))
    assert refused == ("ValidationError", "No updates are to be performed."), (
        f"resending the applied tag update must be refused as a no-op; got {refused!r}")

    after = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert after["StackStatus"] == "UPDATE_COMPLETE", (
        f"the refused update must not start an operation; the stack is {after['StackStatus']!r}")
    assert after["LastUpdatedTime"] == updated_at, (
        f"the refused update moved LastUpdatedTime: {updated_at!r} -> {after['LastUpdatedTime']!r}")
    assert _event_ids(cfn, stack_id) == events_before, (
        "the refused update must add no stack event")

    attached = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["Policy"])[
        "Attributes"].get("Policy")
    assert attached is not None and json.loads(attached) == document, (
        f"the queue must still hold the template's policy; it holds {attached!r}")
    queue_tags = sqs.list_queue_tags(QueueUrl=queue_url).get("Tags", {})
    assert queue_tags == {"sim2real": CHECK}, (
        f"neither stack update may tag the policy's queue; it carries {queue_tags!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
