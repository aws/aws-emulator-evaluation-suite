"""fifo-publish-batch-of-eleven-entries-refused-without-consuming-their-deduplication-ids."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-publish-batch-of-eleven-entries-refused-without-consuming-their-deduplication-ids"
GROUP = "validation"
SERVICES = ["sns"]

_LABEL = "sns-fifo-batch-count-dedup"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO topic refuses an 11-entry PublishBatch whole and stores none of it, so a 10-entry batch
    reusing the first ten deduplication ids is accepted in full and only its bodies arrive, in order.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_PublishBatch.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-batch-api-actions.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = _fifo_topic(ctx, sns)
    queue_url = _fifo_queue_subscribed(ctx, sns, sqs, topic_arn)

    run_tag = ctx.unique_name("b")
    dedup_ids = [f"{run_tag}-d{i}" for i in range(11)]

    def entries(prefix: str, count: int) -> list[dict]:
        return [{"Id": f"{prefix}{i}", "Message": f"{prefix}-body-{i}", "MessageGroupId": "g1",
                 "MessageDeduplicationId": dedup_ids[i]} for i in range(count)]

    code, message = _refusal(lambda: sns.publish_batch(
        TopicArn=topic_arn, PublishBatchRequestEntries=entries("refused", 11)))
    expected = "The batch request contains more entries than permissible."
    assert (code, message) == ("TooManyEntriesInBatchRequest", expected), (
        f"an 11-entry FIFO batch must be refused with TooManyEntriesInBatchRequest {expected!r}, "
        f"got {code!r} {message!r}")

    resp = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=entries("kept", 10))
    ok_ids = sorted(e["Id"] for e in resp.get("Successful", []))
    seq_ok = all(str(e.get("SequenceNumber", "")).isdigit() for e in resp.get("Successful", []))
    assert (ok_ids, resp.get("Failed", []), seq_ok) == (
        sorted(f"kept{i}" for i in range(10)), [], True), (
        f"every entry of a 10-entry FIFO batch must succeed with a numeric SequenceNumber; got "
        f"successful ids {ok_ids!r}, failed {resp.get('Failed')!r}, numeric sequence {seq_ok!r}")

    started = time.monotonic()
    bodies = _receive_until(sqs, queue_url, 10, budget_s=120.0)
    latency = time.monotonic() - started
    bodies += _collect_for(sqs, queue_url, max(10.0, 3 * latency))
    assert bodies == [f"kept-body-{i}" for i in range(10)], (
        "the queue must receive the ten accepted bodies in entry order and nothing of the refused "
        f"batch; got {bodies!r}")


def _fifo_topic(ctx, sns) -> str:
    arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-fifo-batch-") + ".fifo",
        Attributes={"FifoTopic": "true", "ContentBasedDeduplication": "false"},
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    return arn


def _fifo_queue_subscribed(ctx, sns, sqs, topic_arn: str) -> str:
    """A FIFO queue that accepts only this topic, subscribed raw and polled until confirmed."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-fifo-batch-q-") + ".fifo",
        Attributes={"FifoQueue": "true"},
        tags={"sim2real": _LABEL},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                 "Action": "sqs:SendMessage", "Resource": queue_arn,
                 "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    deadline = time.monotonic() + 60.0
    while True:
        attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
        if attrs.get("PendingConfirmation") == "false":
            return url
        if time.monotonic() > deadline:
            raise AssertionError(
                f"subscription still PendingConfirmation={attrs.get('PendingConfirmation')!r}")
        time.sleep(1.0)


def _bodies(sqs, url: str, wait_s: int) -> list[str]:
    """One long poll; each message is deleted on receipt so the group can advance."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=wait_s).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [m["Body"] for m in msgs]


def _receive_until(sqs, url: str, count: int, *, budget_s: float) -> list[str]:
    deadline = time.monotonic() + budget_s
    got: list[str] = []
    while len(got) < count:
        if time.monotonic() > deadline:
            raise AssertionError(f"only {got!r} arrived within {budget_s}s; expected {count}")
        got.extend(_bodies(sqs, url, 5))
    return got


def _collect_for(sqs, url: str, window_s: float) -> list[str]:
    """Every body the queue yields over the whole window, so a late arrival is quoted."""
    deadline = time.monotonic() + window_s
    seen: list[str] = []
    while time.monotonic() < deadline:
        seen.extend(_bodies(sqs, url, 2))
    return seen


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are tolerated."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
