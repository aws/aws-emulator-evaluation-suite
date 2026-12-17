"""cloudcontrol-inline-queue-policy-deny-rejects-sends-until-deleted."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-inline-queue-policy-deny-rejects-sends-until-deleted"
GROUP = "resource-policy"
SERVICES = ["cloudcontrol", "sqs"]

POLICY_TYPE = "AWS::SQS::QueueInlinePolicy"
_SETTLED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
_SEND_ATTEMPTS = 10


def _settle(ctx, cc, token):
    """The ProgressEvent of request ``token`` once it leaves IN_PROGRESS and PENDING."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 60.0))
    stop = time.monotonic() + budget
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _SETTLED:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget:.0f}s")
        time.sleep(2.0)


def _drop_queue(sqs, url):
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


def _clear_policy(sqs, url):
    try:
        sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": ""})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


def _policy(sqs, url, present):
    """The queue's Policy attribute once its presence equals ``present`` (``None`` when absent)."""
    stop = time.monotonic() + 60.0
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["Policy"]).get(
            "Attributes", {}
        )
        if ("Policy" in attrs) == present:
            return attrs.get("Policy")
        if time.monotonic() > stop:
            raise AssertionError(f"the queue attributes stayed {attrs!r} for 60s")
        time.sleep(2.0)


def _first_denial(sqs, url, prefix):
    """Send until a send is refused; returns (refused body, its error, bodies accepted before)."""
    accepted = []
    for attempt in range(_SEND_ATTEMPTS):
        body = f"{prefix}-{attempt}"
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            return body, (exc.response["Error"]["Code"], exc.response["Error"].get("Message")), accepted
        accepted.append(body)
        # A new queue policy exposes no readiness signal; back off before the next send.
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"every one of {_SEND_ATTEMPTS} sends was accepted under the deny policy")


def _first_acceptance(sqs, url, body):
    """Send ``body`` until it is accepted, waiting through AccessDenied while the policy clears."""
    for attempt in range(_SEND_ATTEMPTS):
        try:
            return sqs.send_message(QueueUrl=url, MessageBody=body)["MessageId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"sends were still refused after {_SEND_ATTEMPTS} attempts")


def _drain(sqs, url, wanted):
    """Receive and delete until every body in ``wanted`` has arrived and one receive is empty."""
    seen, stop = set(), time.monotonic() + 90.0
    while True:
        batch = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2, VisibilityTimeout=30
        ).get("Messages", [])
        for msg in batch:
            seen.add(msg["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if wanted <= seen and not batch:
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"after 90s the queue delivered {sorted(seen)!r}, not {wanted!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """An inline queue policy created through Cloud Control makes SQS refuse sends with an explicit
    deny, and deleting it through Cloud Control lets the same sender's messages through again.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations.html
    """
    cc = ctx.client("cloudcontrol")
    sqs = ctx.client("sqs")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]

    queue_name = ctx.unique_name("sim2real-xsvc-ccqp-")
    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: _drop_queue(sqs, queue_url))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(queue_name)}", queue_arn
    ), f"the queue reports ARN {queue_arn!r}"
    partition = queue_arn.split(":")[1]

    sqs.send_message(QueueUrl=queue_url, MessageBody="sent-before-policy")

    document = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RefuseSends",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
        }],
    }
    started = cc.create_resource(
        TypeName=POLICY_TYPE,
        DesiredState=json.dumps({"Queue": queue_url, "PolicyDocument": document}),
        ClientToken=str(uuid.uuid4()),
    )["ProgressEvent"]
    ctx.on_cleanup(lambda: _clear_policy(sqs, queue_url))
    created = _settle(ctx, cc, started["RequestToken"])
    assert created["OperationStatus"] == "SUCCESS", f"the policy create ended {created!r}"
    assert created["Identifier"] == queue_url, (
        f"the policy is identified as {created['Identifier']!r}, not by its queue URL"
    )

    stored = json.loads(_policy(sqs, queue_url, True))
    statement = stored["Statement"][0]
    assert (statement["Effect"], statement["Action"], statement["Resource"]) == (
        "Deny", "sqs:SendMessage", queue_arn
    ), f"SQS stores the statement {statement!r}"

    refused_body, refusal, leaked = _first_denial(sqs, queue_url, "sent-under-policy")
    assert refusal == (
        "AccessDenied",
        f"User: {caller_arn} is not authorized to perform: sqs:sendmessage on resource: "
        f"{queue_arn} with an explicit deny in a resource-based policy",
    ), f"the send under the deny policy answered {refusal!r}"

    removal = cc.delete_resource(TypeName=POLICY_TYPE, Identifier=queue_url)["ProgressEvent"]
    removed = _settle(ctx, cc, removal["RequestToken"])
    assert removed["OperationStatus"] == "SUCCESS", f"the policy delete ended {removed!r}"
    assert _policy(sqs, queue_url, False) is None, "the queue still carries a policy"

    _first_acceptance(sqs, queue_url, "sent-after-delete")
    arrived = _drain(sqs, queue_url, {"sent-before-policy", "sent-after-delete"})
    assert refused_body not in arrived, f"the refused send was still delivered: {sorted(arrived)!r}"
    assert arrived <= {"sent-before-policy", "sent-after-delete", *leaked}, (
        f"the queue delivered bodies nobody sent: {sorted(arrived)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
