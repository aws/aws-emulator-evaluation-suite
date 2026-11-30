"""send-message-to-absent-queue-rejected-with-live-control."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "send-message-to-absent-queue-rejected-with-live-control"
GROUP = "queue"
SERVICES = ["ec2", "lambda", "s3", "sqs"]


@tags("axis:rejection", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SendMessage to a never-created queue URL is refused AWS.SimpleQueueService.NonExistentQueue;
    the same call to a live queue in the same account delivers the body.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_SendMessage.html
    """
    sqs = ctx.client("sqs")
    live_url = sqs.create_queue(tags={"sim2real": CHECK}, QueueName=ctx.unique_name("sim2real-scn-q-"))["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=live_url))

    # never created, so never deleted: not subject to the 60 s window in which SQS remembers a
    # deleted name
    absent_url = live_url.rsplit("/", 1)[0] + "/" + ctx.unique_name("sim2real-scn-absent-")
    body = json.dumps({"requestId": ctx.unique_name("req-"), "amount": 15234.56})

    code, message = _error(lambda: sqs.send_message(QueueUrl=absent_url, MessageBody=body))
    assert code == "AWS.SimpleQueueService.NonExistentQueue", (
        f"sending to a never-created queue returned {code!r}, expected "
        f"AWS.SimpleQueueService.NonExistentQueue"
    )
    assert message == "The specified queue does not exist.", (
        f"sending to a never-created queue read {message!r}, expected 'The specified queue does not exist.'"
    )

    assert _queue_urls(ctx, "sim2real-scn-absent-") == [], (
        f"the refused send created queues: {_queue_urls(ctx, 'sim2real-scn-absent-')!r}"
    )

    # positive control: the same call against the live queue delivers, and delivers that body
    sent = sqs.send_message(QueueUrl=live_url, MessageBody=body)
    assert sent["MessageId"], f"the control send returned no MessageId: {sent!r}"
    received = sqs.receive_message(
        QueueUrl=live_url, MaxNumberOfMessages=1, WaitTimeSeconds=20
    ).get("Messages", [])
    assert len(received) == 1, (
        f"the control queue returned {len(received)} messages; if the live send had also failed the "
        f"assertion above would be about credentials or the endpoint, not about the queue's existence"
    )
    assert received[0]["Body"] == body, (
        f"the control queue returned body {received[0]['Body']!r}, sent {body!r}"
    )


def _queue_urls(ctx, prefix: str) -> list[str]:
    """PAGINATED queue URLs whose name starts with *prefix*."""
    found: list[str] = []
    for page in ctx.client("sqs").get_paginator("list_queues").paginate(QueueNamePrefix=prefix):
        found.extend(page.get("QueueUrls") or [])
    return found

def _error(fn) -> tuple[str, str]:
    """(Error.Code, Error.Message) fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
