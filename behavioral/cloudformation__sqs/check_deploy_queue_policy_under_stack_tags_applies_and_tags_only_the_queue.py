"""deploy-queue-policy-under-stack-tags-applies-and-tags-only-the-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, WaiterError

from behavioral_harness import tags

CHECK = "deploy-queue-policy-under-stack-tags-applies-and-tags-only-the-queue"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]


def _stack_body(queue_name: str, account: str) -> str:
    owner = f"arn:aws:iam::{account}:root"
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Inbox": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": queue_name}},
            "InboxAccess": {
                "Type": "AWS::SQS::QueuePolicy",
                "Properties": {
                    "Queues": [{"Ref": "Inbox"}],
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Sid": "OwnerSend",
                            "Effect": "Allow",
                            "Principal": {"AWS": owner},
                            "Action": "sqs:SendMessage",
                            "Resource": {"Fn::GetAtt": ["Inbox", "Arn"]},
                        }],
                    },
                },
            },
        },
    })


def _status(cf, stack_id: str) -> str:
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack and block until CloudFormation reports DELETE_COMPLETE."""
    try:
        cf.delete_stack(StackName=stack_id)
        cf.get_waiter("stack_delete_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    except WaiterError as exc:
        raise AssertionError(f"stack teardown stopped at {_status(cf, stack_id)!r}") from exc
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise


def _first_body(sqs, url: str, deadline_s: float = 30.0) -> list:
    end = time.monotonic() + deadline_s
    while True:
        got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5)
        bodies = [m["Body"] for m in got.get("Messages", [])]
        if bodies or time.monotonic() > end:
            return bodies


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Stack-level tags do not stop an untaggable AWS::SQS::QueuePolicy from deploying: the policy
    lands on the queue as written, only the queue carries the tags, and the queue serves messages.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack_name = ctx.unique_name("sim2real-xsvc-qpol-")
    queue_name = ctx.unique_name("sim2real-xsvc-qpolq-")
    stack_tags = {"sim2real": CHECK, "sim2real-layer": "queue-policy"}

    stack_id = cf.create_stack(
        StackName=stack_name,
        TemplateBody=_stack_body(queue_name, ctx.account),
        Tags=[{"Key": k, "Value": v} for k, v in stack_tags.items()],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    try:
        cf.get_waiter("stack_create_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    except WaiterError as exc:
        raise AssertionError(
            f"stack with a QueuePolicy under stack tags ended in {_status(cf, stack_id)!r}"
        ) from exc

    pages = cf.get_paginator("list_stack_resources").paginate(StackName=stack_id)
    by_id = {r["LogicalResourceId"]: r for p in pages for r in p["StackResourceSummaries"]}
    assert set(by_id) == {"Inbox", "InboxAccess"}, f"stack resources were {sorted(by_id)!r}"
    states = {k: v["ResourceStatus"] for k, v in by_id.items()}
    assert states == {"Inbox": "CREATE_COMPLETE", "InboxAccess": "CREATE_COMPLETE"}, (
        f"resource states were {states!r}")

    url = by_id["Inbox"]["PhysicalResourceId"]
    assert url == sqs.get_queue_url(QueueName=queue_name)["QueueUrl"], (
        "the queue's physical id is not the URL SQS resolves for its name")

    queue_tags = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    assert queue_tags == stack_tags, (
        f"ListQueueTags on the stack's queue returned {queue_tags!r}, expected {stack_tags!r}")

    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy", "QueueArn"])
    arn = attrs["Attributes"]["QueueArn"]
    assert "Policy" in attrs["Attributes"], (
        f"the queue carries no Policy attribute; attributes were {sorted(attrs['Attributes'])!r}")
    stmts = json.loads(attrs["Attributes"]["Policy"])["Statement"]
    assert len(stmts) == 1, f"the queue policy holds {len(stmts)} statements, expected 1"
    got = stmts[0]
    want = {
        "Sid": "OwnerSend", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sqs:SendMessage", "Resource": arn,
    }
    assert {k: got.get(k) for k in want} == want, (
        f"the applied statement differs from the template in "
        f"{sorted(k for k in want if got.get(k) != want[k])!r}")

    body = f"through {stack_name}"
    sqs.send_message(QueueUrl=url, MessageBody=body)
    bodies = _first_body(sqs, url)
    assert bodies == [body], f"the stack's queue returned {bodies!r} after one send"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
