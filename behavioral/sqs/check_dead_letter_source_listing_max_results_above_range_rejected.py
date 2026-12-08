"""dead-letter-source-listing-max-results-above-range-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-letter-source-listing-max-results-above-range-rejected"
GROUP = "dead-letter-queues"
SERVICES = ["sqs"]

GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
RANGE_MSG = (
    "Value for parameter MaxResults is invalid. Reason: MaxResults must be an integer between 1 and 1000."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the queue's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the listing to be refused, but it answered {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListDeadLetterSourceQueues refuses MaxResults=1001 with InvalidParameterValue, while 1000 and 1
    both list the dead-letter queue's one source, and the refusal leaves the redrive wiring intact.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ListDeadLetterSourceQueues.html
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-dlqmax-")
    dlq_url = sqs.create_queue(QueueName=f"{stem}-dlq", tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url), *GONE_QUEUE))
    dlq_arn = sqs.get_queue_attributes(
        QueueUrl=dlq_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    src_url = sqs.create_queue(
        QueueName=f"{stem}-src",
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "2"})},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=src_url), *GONE_QUEUE))

    # The source index is eventually consistent after the redrive policy is set.
    deadline = time.monotonic() + min(120.0, max(10.0, ctx.time_left() - 60))
    while True:
        at_floor = sqs.list_dead_letter_source_queues(QueueUrl=dlq_url, MaxResults=1)
        if at_floor.get("queueUrls", []) == [src_url] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert at_floor.get("queueUrls", []) == [src_url], (
        f"MaxResults=1 listed {len(at_floor.get('queueUrls', []))} URLs, expected the one source"
    )
    at_cap = sqs.list_dead_letter_source_queues(QueueUrl=dlq_url, MaxResults=1000)
    assert at_cap.get("queueUrls", []) == [src_url], (
        f"MaxResults=1000 listed {len(at_cap.get('queueUrls', []))} URLs, expected the one source"
    )
    assert at_cap.get("NextToken") is None, (
        f"MaxResults=1000 over one source carried NextToken {at_cap.get('NextToken')!r}"
    )

    got = _refusal(lambda: sqs.list_dead_letter_source_queues(QueueUrl=dlq_url, MaxResults=1001))
    assert got == ("InvalidParameterValue", RANGE_MSG), (
        f"MaxResults=1001 was refused with {got!r}, expected InvalidParameterValue and the "
        f"range message"
    )

    # The refusal changed nothing: the source is still listed and still redrives to this queue.
    after = sqs.list_dead_letter_source_queues(QueueUrl=dlq_url)
    assert after.get("queueUrls", []) == [src_url], (
        f"after the refusal the listing named {len(after.get('queueUrls', []))} URLs, expected the one source"
    )
    policy = json.loads(sqs.get_queue_attributes(
        QueueUrl=src_url, AttributeNames=["RedrivePolicy"]
    )["Attributes"]["RedrivePolicy"])
    assert policy["deadLetterTargetArn"] == dlq_arn, (
        "the source's redrive policy no longer targets the dead-letter queue"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
