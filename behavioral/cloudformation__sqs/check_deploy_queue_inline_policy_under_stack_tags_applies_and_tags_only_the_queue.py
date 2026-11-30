"""deploy-queue-inline-policy-under-stack-tags-applies-and-tags-only-the-queue."""
from __future__ import annotations

import json

from botocore.exceptions import WaiterError

from behavioral_harness import tags

CHECK = "deploy-queue-inline-policy-under-stack-tags-applies-and-tags-only-the-queue"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs"]


def _document(account: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OwnerReceive",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage"],
            "Resource": {"Fn::GetAtt": ["Mailbox", "Arn"]},
        }],
    }


def _template(queue_name: str, account: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Mailbox": {
                "Type": "AWS::SQS::Queue",
                "Properties": {"QueueName": queue_name, "VisibilityTimeout": 20},
            },
            "MailboxInline": {
                "Type": "AWS::SQS::QueueInlinePolicy",
                "Properties": {"Queue": {"Ref": "Mailbox"}, "PolicyDocument": _document(account)},
            },
        },
    })


def _stack_state(cf, stack_id: str) -> str:
    return cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _teardown_stack(cf, stack_id: str) -> None:
    """DeleteStack, then wait for DELETE_COMPLETE; anything else raises."""
    cf.delete_stack(StackName=stack_id)
    try:
        cf.get_waiter("stack_delete_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    except WaiterError as exc:
        raise AssertionError(f"stack delete stopped at {_stack_state(cf, stack_id)!r}") from exc


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An untaggable AWS::SQS::QueueInlinePolicy deploys under stack-level tags: its statement is
    applied to the queue, the tags reach only the queue, and a message round-trips through it.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    stack_name = ctx.unique_name("sim2real-xsvc-qinl-")
    queue_name = ctx.unique_name("sim2real-xsvc-qinlq-")
    labels = {"sim2real": CHECK, "sim2real-tier": "inline-policy"}

    stack_id = cf.create_stack(
        StackName=stack_name,
        TemplateBody=_template(queue_name, ctx.account),
        Tags=[{"Key": k, "Value": v} for k, v in sorted(labels.items())],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _teardown_stack(cf, sid))
    try:
        cf.get_waiter("stack_create_complete").wait(
            StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    except WaiterError as exc:
        raise AssertionError(
            f"the inline-policy stack under stack tags ended in {_stack_state(cf, stack_id)!r}"
        ) from exc

    inline = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="MailboxInline")["StackResourceDetail"]
    assert inline["ResourceStatus"] == "CREATE_COMPLETE", (
        f"the QueueInlinePolicy resource is {inline['ResourceStatus']!r}")
    queue = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Mailbox")["StackResourceDetail"]
    url = queue["PhysicalResourceId"]
    assert url == sqs.get_queue_url(QueueName=queue_name)["QueueUrl"], (
        "the queue's physical id differs from the URL SQS returns for its name")

    found = sqs.list_queue_tags(QueueUrl=url).get("Tags", {})
    assert found == labels, f"the stack's queue carries tags {found!r}, expected {labels!r}"

    attrs = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["Policy", "QueueArn", "VisibilityTimeout"])["Attributes"]
    assert attrs.get("VisibilityTimeout") == "20", (
        f"VisibilityTimeout is {attrs.get('VisibilityTimeout')!r}, the template set 20")
    assert "Policy" in attrs, f"no Policy attribute on the queue: {sorted(attrs)!r}"
    statements = json.loads(attrs["Policy"])["Statement"]
    assert [s.get("Sid") for s in statements] == ["OwnerReceive"], (
        f"policy statement ids are {[s.get('Sid') for s in statements]!r}")
    stmt = statements[0]
    assert sorted(stmt.get("Action", [])) == ["sqs:DeleteMessage", "sqs:ReceiveMessage"], (
        f"statement actions are {stmt.get('Action')!r}")
    assert stmt.get("Resource") == attrs["QueueArn"], "statement resource is not the queue's ARN"
    assert stmt.get("Principal") == {"AWS": f"arn:aws:iam::{ctx.account}:root"}, (
        "statement principal is not the owning account's root")

    payload = f"inline {stack_name}"
    sqs.send_message(QueueUrl=url, MessageBody=payload)
    seen = []
    for _ in range(6):
        out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=1, WaitTimeSeconds=5)
        seen = out.get("Messages", [])
        if seen:
            break
    assert [m["Body"] for m in seen] == [payload], (
        f"receive returned {[m['Body'] for m in seen]!r} after one send")
    sqs.delete_message(QueueUrl=url, ReceiptHandle=seen[0]["ReceiptHandle"])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
