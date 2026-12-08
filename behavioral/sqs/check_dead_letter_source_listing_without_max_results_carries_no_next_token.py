"""dead-letter-source-listing-without-max-results-carries-no-next-token."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dead-letter-source-listing-without-max-results-carries-no-next-token"
GROUP = "dead-letter-queues"
SERVICES = ["sqs"]

GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
SOURCES = 3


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


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Listing a dead-letter queue's sources without MaxResults returns every source and no NextToken;
    the same listing with MaxResults below the source count pages with a NextToken.

    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/list-all-queues-pagination.html
    Reference: https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_ListDeadLetterSourceQueues.html
    """
    sqs = ctx.client("sqs")
    stem = ctx.unique_name("sim2real-dlqsrc-")
    dlq_url = sqs.create_queue(QueueName=f"{stem}-dlq", tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=dlq_url), *GONE_QUEUE))
    dlq_arn = sqs.get_queue_attributes(
        QueueUrl=dlq_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    redrive = json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "3"})

    expected = set()
    for i in range(SOURCES):
        url = sqs.create_queue(
            QueueName=f"{stem}-src{i}", Attributes={"RedrivePolicy": redrive},
            tags={"sim2real": CHECK},
        )["QueueUrl"]
        ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *GONE_QUEUE))
        expected.add(url)

    # The source index is eventually consistent after the redrive policies are set.
    deadline = time.monotonic() + min(120.0, max(10.0, ctx.time_left() - 60))
    while True:
        unpaged = sqs.list_dead_letter_source_queues(QueueUrl=dlq_url)
        listed = set(unpaged.get("queueUrls", []))
        if listed == expected or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == expected, (
        f"the unpaged listing named {len(listed)} sources ({len(listed & expected)} of ours), "
        f"expected exactly the {SOURCES} created"
    )
    assert len(unpaged.get("queueUrls", [])) == SOURCES, (
        f"the unpaged listing repeated a source: {len(unpaged.get('queueUrls', []))} URLs for {SOURCES} queues"
    )
    assert unpaged.get("NextToken") is None, (
        f"a listing without MaxResults carried NextToken {unpaged.get('NextToken')!r}"
    )

    first = sqs.list_dead_letter_source_queues(QueueUrl=dlq_url, MaxResults=SOURCES - 1)
    assert len(first["queueUrls"]) == SOURCES - 1, (
        f"MaxResults={SOURCES - 1} returned {len(first['queueUrls'])} URLs"
    )
    assert first.get("NextToken"), (
        f"MaxResults={SOURCES - 1} over {SOURCES} sources carried no NextToken: {first!r}"
    )
    rest = sqs.list_dead_letter_source_queues(
        QueueUrl=dlq_url, MaxResults=SOURCES - 1, NextToken=first["NextToken"]
    )
    assert rest.get("NextToken") is None, (
        f"the final page carried NextToken {rest.get('NextToken')!r}"
    )
    walked = first["queueUrls"] + rest["queueUrls"]
    assert len(walked) == SOURCES and set(walked) == expected, (
        f"the two pages named {len(walked)} URLs ({len(set(walked) & expected)} of ours), "
        f"expected each of the {SOURCES} sources once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
