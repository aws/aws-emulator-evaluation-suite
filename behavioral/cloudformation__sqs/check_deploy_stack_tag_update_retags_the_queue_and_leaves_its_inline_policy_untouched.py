"""deploy-stack-tag-update-retags-the-queue-and-leaves-its-inline-policy-untouched."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-stack-tag-update-retags-the-queue-and-leaves-its-inline-policy-untouched"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]

_TAG_KEY = "sim2real-release"


def _template(account: str) -> str:
    """A queue and an AWS::SQS::QueueInlinePolicy attached to it."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "OrdersQueue": {"Type": "AWS::SQS::Queue"},
            "OrdersPolicy": {
                "Type": "AWS::SQS::QueueInlinePolicy",
                "Properties": {
                    "Queue": {"Ref": "OrdersQueue"},
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": "OwnAccountReceives",
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                            "Action": "sqs:ReceiveMessage",
                            "Resource": {"Fn::GetAtt": ["OrdersQueue", "Arn"]},
                        }],
                    },
                },
            },
        },
    })


def _finish(cf, stack_id, done, budget_s=600.0):
    """Read DescribeStacks every 3 s until the status leaves its in-progress form; return it."""
    stop = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            assert stack["StackStatus"] in done, (
                f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
            )
            return stack
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(3)


def _tear_down(cf, stack_id):
    """Delete the stack by id and raise unless it reaches DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    _finish(cf, stack_id, {"DELETE_COMPLETE"}, budget_s=900.0)


def _events(cf, stack_id):
    """Every stack event, newest first, across all pages."""
    pages = cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [e for page in pages for e in page["StackEvents"]]


def _tag_value(sqs, url, want, budget_s=60.0):
    """ListQueueTags until the release tag reads ``want``; return the tags."""
    stop = time.monotonic() + budget_s
    while True:
        found = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
        if found.get(_TAG_KEY) == want:
            return found
        if time.monotonic() > stop:
            raise AssertionError(f"the queue tags were {found!r}, not {_TAG_KEY}={want!r}")
        time.sleep(3)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Stack tags reach the queue, and a tags-only stack update retags it in place, while the
    untaggable AWS::SQS::QueueInlinePolicy is left without any update of its own.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack_name = ctx.unique_name("sim2real-xsvc-qinline-")
    body = _template(ctx.account)

    def stack_tags(release):
        return [{"Key": "sim2real", "Value": CHECK}, {"Key": _TAG_KEY, "Value": release}]

    stack_id = cf.create_stack(StackName=stack_name, TemplateBody=body, Tags=stack_tags("one"))[
        "StackId"
    ]
    ctx.on_cleanup(lambda sid=stack_id: _tear_down(cf, sid))
    _finish(cf, stack_id, {"CREATE_COMPLETE"})

    resources = {
        r["LogicalResourceId"]: r["PhysicalResourceId"]
        for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    }
    queue_url = resources["OrdersQueue"]
    assert resources["OrdersPolicy"] == queue_url, (
        f"the inline policy's physical id {resources['OrdersPolicy']!r} is not its queue URL"
    )
    first = _tag_value(sqs, queue_url, "one")
    assert first.get(_TAG_KEY) == "one", f"the queue carries tags {first!r} after create"
    policy_before = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["Policy"]
    )["Attributes"]["Policy"]
    assert [s["Sid"] for s in json.loads(policy_before)["Statement"]] == ["OwnAccountReceives"], (
        f"the queue policy after create is {policy_before!r}"
    )
    seen_before = {e["EventId"] for e in _events(cf, stack_id)}

    cf.update_stack(StackName=stack_id, UsePreviousTemplate=True, Tags=stack_tags("two"))
    _finish(cf, stack_id, {"UPDATE_COMPLETE"})

    after = _tag_value(sqs, queue_url, "two")
    assert after.get(_TAG_KEY) == "two", f"the queue carries tags {after!r} after the tag update"
    current = {
        r["LogicalResourceId"]: r["PhysicalResourceId"]
        for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]
    }
    assert current == resources, f"a tags-only update changed physical ids: {current!r}"

    fresh = [e for e in _events(cf, stack_id) if e["EventId"] not in seen_before]
    touched = sorted({e["LogicalResourceId"] for e in fresh if e["LogicalResourceId"] != stack_name})
    assert touched == ["OrdersQueue"], (
        f"the tags-only update produced resource events for {touched!r}; only the queue is taggable"
    )
    policy_after = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["Policy"]
    )["Attributes"]["Policy"]
    assert json.loads(policy_after) == json.loads(policy_before), (
        f"the queue policy changed across a tags-only update: {policy_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
