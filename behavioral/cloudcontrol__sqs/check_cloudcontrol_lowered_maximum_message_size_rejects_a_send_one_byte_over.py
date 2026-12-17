"""cloudcontrol-lowered-maximum-message-size-rejects-a-send-one-byte-over."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-lowered-maximum-message-size-rejects-a-send-one-byte-over"
GROUP = "message-size"
SERVICES = ["cloudcontrol", "sqs"]

QUEUE_TYPE = "AWS::SQS::Queue"
LIMIT = 1024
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


def _remove_queue(sqs, name):
    """Delete the queue called ``name`` if it exists."""
    try:
        url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise


def _body(tag, size):
    """An ASCII body of exactly ``size`` bytes that starts with ``tag``."""
    return (tag + "." * size)[:size]


def _size_attribute(sqs, url, want):
    """The queue's MaximumMessageSize once SQS reports ``want``."""
    stop = time.monotonic() + 60.0
    while True:
        got = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["MaximumMessageSize"])[
            "Attributes"
        ]["MaximumMessageSize"]
        if got == want:
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"MaximumMessageSize stayed {got!r} for 60s, expected {want!r}")
        time.sleep(2.0)


def _first_oversize_refusal(sqs, url):
    """Send LIMIT+1 bytes until refused; returns (refused body, error, bodies accepted before)."""
    accepted = []
    for attempt in range(_SEND_ATTEMPTS):
        body = _body(f"over{attempt}", LIMIT + 1)
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValue":
                raise
            return body, (err["Code"], err.get("Message")), accepted
        accepted.append(body)
        # A queue attribute change exposes no readiness signal; back off before the next send.
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError(f"{_SEND_ATTEMPTS} sends of {LIMIT + 1} bytes were all accepted")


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
            raise AssertionError(f"after 90s the queue delivered {len(seen)} of the bodies sent")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data",
      "dp:api")
def run(ctx) -> None:
    """A MaximumMessageSize patched through Cloud Control is enforced by SendMessage: a body one
    byte over it is refused with InvalidParameterValue while a body of exactly the limit is accepted.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SetQueueAttributes.html
    """
    cc = ctx.client("cloudcontrol")
    sqs = ctx.client("sqs")

    name = ctx.unique_name("sim2real-xsvc-ccmax-")
    started = cc.create_resource(
        TypeName=QUEUE_TYPE,
        DesiredState=json.dumps({"QueueName": name, "Tags": [{"Key": "sim2real", "Value": CHECK}]}),
        ClientToken=str(uuid.uuid4()),
    )["ProgressEvent"]
    ctx.on_cleanup(lambda: _remove_queue(sqs, name))
    created = _settle(ctx, cc, started["RequestToken"])
    assert created["OperationStatus"] == "SUCCESS", f"the queue create ended {created!r}"
    url = created["Identifier"]
    native_url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    assert native_url == url, f"Cloud Control names the queue {url!r}, SQS names it {native_url!r}"

    roomy = _body("roomy", LIMIT + 1)
    sqs.send_message(QueueUrl=url, MessageBody=roomy)

    patch = cc.update_resource(
        TypeName=QUEUE_TYPE,
        Identifier=url,
        PatchDocument=json.dumps([{"op": "add", "path": "/MaximumMessageSize", "value": LIMIT}]),
    )["ProgressEvent"]
    patched = _settle(ctx, cc, patch["RequestToken"])
    assert patched["OperationStatus"] == "SUCCESS", f"the size patch ended {patched!r}"
    _size_attribute(sqs, url, str(LIMIT))

    refused_body, refusal, leaked = _first_oversize_refusal(sqs, url)
    assert refusal == (
        "InvalidParameterValue",
        f"One or more parameters are invalid. Reason: Message must be shorter than {LIMIT} bytes.",
    ), f"a {LIMIT + 1}-byte send answered {refusal!r}"

    exact = _body("exact", LIMIT)
    sqs.send_message(QueueUrl=url, MessageBody=exact)

    arrived = _drain(sqs, url, {roomy, exact})
    assert refused_body not in arrived, "the refused oversize body was still delivered"
    assert arrived <= {roomy, exact, *leaked}, (
        f"the queue delivered {len(arrived - {roomy, exact, *leaked})} bodies nobody sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
