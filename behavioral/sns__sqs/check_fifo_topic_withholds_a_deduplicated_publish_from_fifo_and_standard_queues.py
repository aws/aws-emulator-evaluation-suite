"""fifo-topic-withholds-a-deduplicated-publish-from-fifo-and-standard-queues."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-withholds-a-deduplicated-publish-from-fifo-and-standard-queues"
GROUP = "topic-types"
SERVICES = ["sns", "sqs"]

RECEIVE_WAIT_S = 90


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, fifo: bool) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-xsvc-dd-") + (".fifo" if fifo else "")
    attrs = {"FifoQueue": "true"} if fifo else {}
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _allow_topic(sqs, url: str, queue_arn: str, topic_arn: str) -> None:
    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "FifoTopicDelivers",
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})


def _bodies(sqs, url: str) -> list[str]:
    """One receive's notification bodies, in receive order; each is deleted."""
    out = []
    for m in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                 WaitTimeSeconds=2).get("Messages", []):
        out.append(json.loads(m["Body"])["Message"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _until(sqs, url: str, last: str) -> tuple[list[str], float]:
    """Bodies received until ``last`` arrives, and the seconds that took."""
    started = time.monotonic()
    seen: list[str] = []
    while last not in seen:
        assert time.monotonic() - started < RECEIVE_WAIT_S, (
            f"{last!r} did not arrive in {RECEIVE_WAIT_S}s; received {seen!r}"
        )
        seen.extend(_bodies(sqs, url))
    return seen, time.monotonic() - started


@tags("axis:negative-delivery", "cap:c2", "concern:eventing", "concern:negative-classes",
      "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO topic drops a publish that reuses a deduplication id within the interval: neither its
    FIFO nor its standard queue subscriber receives it, while the publishes around it arrive.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    std_url, std_arn = _queue(ctx, sqs, fifo=False)
    fifo_url, fifo_arn = _queue(ctx, sqs, fifo=True)
    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-dd-") + ".fifo",
                             Attributes={"FifoTopic": "true"},
                             Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))
    for url, arn in ((std_url, std_arn), (fifo_url, fifo_arn)):
        _allow_topic(sqs, url, arn, topic)
        sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn,
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
        ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    reused = ctx.unique_name("dedup-")
    first = sns.publish(TopicArn=topic, Message="first", MessageGroupId="g",
                        MessageDeduplicationId=reused)
    repeat = sns.publish(TopicArn=topic, Message="repeat", MessageGroupId="g",
                         MessageDeduplicationId=reused)
    assert repeat["MessageId"] == first["MessageId"], (
        "a publish reusing a deduplication id should answer with the original MessageId; "
        f"the ids matched: {repeat['MessageId'] == first['MessageId']!r}"
    )
    sns.publish(TopicArn=topic, Message="after", MessageGroupId="g",
                MessageDeduplicationId=ctx.unique_name("dedup-"))

    # FIFO order within the group is the barrier: a delivered repeat would precede "after".
    on_fifo, latency = _until(sqs, fifo_url, "after")
    assert on_fifo == ["first", "after"], f"the FIFO queue received {on_fifo!r} in order"

    on_std, std_latency = _until(sqs, std_url, "after")
    window = max(10.0, 3 * max(latency, std_latency))
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        on_std.extend(_bodies(sqs, std_url))
        on_fifo.extend(_bodies(sqs, fifo_url))
    assert sorted(on_std) == ["after", "first"], (
        f"the standard queue received {sorted(on_std)!r} over a {window:.0f}s window"
    )
    assert on_fifo == ["first", "after"], f"the FIFO queue later received {on_fifo[2:]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
