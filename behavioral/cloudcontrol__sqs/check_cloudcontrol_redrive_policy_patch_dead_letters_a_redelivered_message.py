"""cloudcontrol-redrive-policy-patch-dead-letters-a-redelivered-message."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-redrive-policy-patch-dead-letters-a-redelivered-message"
GROUP = "dead-letter"
SERVICES = ["cloudcontrol", "sqs"]

QUEUE_TYPE = "AWS::SQS::Queue"
_SETTLED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
_MAX_RECEIVES = 1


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


def _drop_named_queue(sqs, name):
    try:
        url = sqs.get_queue_url(QueueName=name)["QueueUrl"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
            raise
        return
    _drop_queue(sqs, url)


def _stored_redrive(sqs, url):
    """The queue's RedrivePolicy, parsed, once SQS reports one."""
    stop = time.monotonic() + 60.0
    while True:
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["RedrivePolicy"]).get(
            "Attributes", {}
        )
        if "RedrivePolicy" in attrs:
            return json.loads(attrs["RedrivePolicy"])
        if time.monotonic() > stop:
            raise AssertionError(f"no RedrivePolicy after 60s: {attrs!r}")
        time.sleep(2.0)


def _receive_once(sqs, url, body):
    """Receive ``body`` from ``url`` with no visibility hold; its message, or None."""
    batch = sqs.receive_message(
        QueueUrl=url,
        MaxNumberOfMessages=10,
        WaitTimeSeconds=1,
        VisibilityTimeout=0,
        MessageSystemAttributeNames=["ApproximateReceiveCount"],
    ).get("Messages", [])
    return next((m for m in batch if m["Body"] == body), None)


def _redelivered(sqs, url, body, times):
    """The message carrying ``body`` once it has been received ``times`` times from ``url``."""
    got, stop = [], time.monotonic() + 60.0
    while len(got) < times:
        msg = _receive_once(sqs, url, body)
        if msg is not None:
            got.append(msg)
        elif time.monotonic() > stop:
            raise AssertionError(f"{body!r} was received {len(got)} of {times} times in 60s")
    return got[-1]


def _dead_lettered(sqs, source_url, dlq_url, body):
    """Keep receiving ``body`` from the source until it is found in the dead-letter queue;
    the source never hands it out once its receive count has reached maxReceiveCount."""
    stop = time.monotonic() + 120.0
    while True:
        again = _receive_once(sqs, source_url, body)
        if again is not None:
            count = int(again["Attributes"]["ApproximateReceiveCount"])
            raise AssertionError(
                f"the source delivered {body!r} with receive count {count} past "
                f"maxReceiveCount {_MAX_RECEIVES}"
            )
        found = _receive_once(sqs, dlq_url, body)
        if found is not None:
            return found
        if time.monotonic() > stop:
            raise AssertionError(f"{body!r} never reached the dead-letter queue in 120s")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A RedrivePolicy patched onto a queue through Cloud Control is what SQS enforces: the source
    delivers a message maxReceiveCount times, then moves it to the dead-letter queue with its id.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-dead-letter-queues.html
    """
    cc = ctx.client("cloudcontrol")
    sqs = ctx.client("sqs")

    dlq_name = ctx.unique_name("sim2real-xsvc-ccdl-")
    dlq_url = sqs.create_queue(QueueName=dlq_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(lambda: _drop_queue(sqs, dlq_url))
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq_url, AttributeNames=["QueueArn"])[
        "Attributes"
    ]["QueueArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(dlq_name)}", dlq_arn
    ), f"the dead-letter queue reports ARN {dlq_arn!r}"

    source_name = ctx.unique_name("sim2real-xsvc-ccsrc-")
    started = cc.create_resource(
        TypeName=QUEUE_TYPE,
        DesiredState=json.dumps({
            "QueueName": source_name,
            "Tags": [{"Key": "sim2real", "Value": CHECK}],
        }),
        ClientToken=str(uuid.uuid4()),
    )["ProgressEvent"]
    ctx.on_cleanup(lambda: _drop_named_queue(sqs, source_name))
    created = _settle(ctx, cc, started["RequestToken"])
    assert created["OperationStatus"] == "SUCCESS", f"the queue create ended {created!r}"
    source_url = created["Identifier"]
    native_url = sqs.get_queue_url(QueueName=source_name)["QueueUrl"]
    assert native_url == source_url, (
        f"Cloud Control identifies the queue as {source_url!r}, SQS as {native_url!r}"
    )

    sqs.send_message(QueueUrl=source_url, MessageBody="before-redrive")
    held = _redelivered(sqs, source_url, "before-redrive", _MAX_RECEIVES + 1)
    count = int(held["Attributes"]["ApproximateReceiveCount"])
    assert count > _MAX_RECEIVES, f"the message was received {count} times without redrive"
    sqs.delete_message(QueueUrl=source_url, ReceiptHandle=held["ReceiptHandle"])

    redrive = {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": _MAX_RECEIVES}
    patch = cc.update_resource(
        TypeName=QUEUE_TYPE,
        Identifier=source_url,
        PatchDocument=json.dumps([{"op": "add", "path": "/RedrivePolicy", "value": redrive}]),
    )["ProgressEvent"]
    patched = _settle(ctx, cc, patch["RequestToken"])
    assert patched["OperationStatus"] == "SUCCESS", f"the redrive patch ended {patched!r}"
    stored = _stored_redrive(sqs, source_url)
    assert (stored["deadLetterTargetArn"], int(stored["maxReceiveCount"])) == (
        dlq_arn, _MAX_RECEIVES
    ), f"SQS stores the redrive policy {stored!r}"

    sent_id = sqs.send_message(QueueUrl=source_url, MessageBody="after-redrive")["MessageId"]
    assert _receive_once(sqs, dlq_url, "after-redrive") is None, (
        "the dead-letter queue holds the message before the source ever delivered it"
    )
    first = _redelivered(sqs, source_url, "after-redrive", _MAX_RECEIVES)
    assert first["MessageId"] == sent_id, "the source delivered another MessageId than was sent"
    count = int(first["Attributes"]["ApproximateReceiveCount"])
    assert count == _MAX_RECEIVES, (
        f"the source delivered the message with receive count {count}, not {_MAX_RECEIVES}"
    )
    assert _receive_once(sqs, dlq_url, "after-redrive") is None, (
        f"the dead-letter queue holds the message after {count} receive(s), "
        f"before maxReceiveCount {_MAX_RECEIVES} is exceeded"
    )
    moved = _dead_lettered(sqs, source_url, dlq_url, "after-redrive")
    assert moved["MessageId"] == sent_id, (
        "the dead-lettered message carries another MessageId than the one SQS returned at send"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
