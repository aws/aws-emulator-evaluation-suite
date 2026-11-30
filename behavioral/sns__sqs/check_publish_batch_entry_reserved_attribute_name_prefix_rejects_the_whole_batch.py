"""publish-batch-entry-reserved-attribute-name-prefix-rejects-the-whole-batch."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-batch-entry-reserved-attribute-name-prefix-rejects-the-whole-batch"

GROUP = "overly-permissive"

SERVICES = ["sns", "sqs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` is forgiven."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_topic(ctx):
    """CreateTopic (tagged, registers DeleteTopic). Returns the ARN."""
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-behav-snsq-resv-topic-")
    arn = sns.create_topic(
        Name=name, Tags=[{"Key": "sim2real", "Value": "snsq-resv"}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _create_queue(ctx, topic_arn: str):
    """Create an SQS queue whose policy admits SendMessage only from ``topic_arn``. Returns (url, arn)."""
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-behav-snsq-resv-queue-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": "snsq-resv"})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }
        ],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _subscribe(ctx, topic_arn: str, queue_arn: str) -> str:
    """Subscribe the queue to the topic (registers Unsubscribe). Returns the subscription ARN."""
    sns = ctx.client("sns")
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    return sub_arn


def _envelope_message(body: str) -> str:
    """The ``Message`` field of a (non-raw) SNS->SQS JSON envelope."""
    return json.loads(body).get("Message", "")


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own cap, ended a wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _drain_until(ctx, queue_url: str, wanted: set[str], timeout_s: float = 60.0) -> list[str]:
    """Receive and delete until every Message in ``wanted`` has arrived; returns every Message seen."""
    sqs = ctx.client("sqs")
    seen: list[str] = []
    limit = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + limit
    while not wanted <= set(seen):
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"waiting for {sorted(wanted)!r}: the run budget ended first; not graded")
            raise AssertionError(f"{sorted(wanted - set(seen))!r} never arrived within {limit:.0f}s; saw {seen!r}")
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            seen.append(_envelope_message(msg.get("Body", "")))
    return seen


_REFUSED = (
    "ParameterValueInvalid",
    "Message attribute names starting with 'AWS.' or 'Amazon.' are reserved for use by Amazon.",
)


def _error(fn):
    """``(code, message)`` of the ``ClientError`` ``fn()`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PublishBatch with one entry using the reserved "AWS." attribute prefix is refused whole
    with its exact message: neither entry reaches the queue before a later marker, and the clean
    entry resent alone arrives exactly once.
    """
    sns = ctx.client("sns")
    topic_arn = _create_topic(ctx)
    queue_url, queue_arn = _create_queue(ctx, topic_arn)
    _subscribe(ctx, topic_arn, queue_arn)

    run_id = ctx.unique_name("snsq-resv-")
    # Positive control: a one-entry batch on the same wiring is delivered.
    calibration_body = f"{run_id}-calibration"
    sns.publish_batch(
        TopicArn=topic_arn, PublishBatchRequestEntries=[{"Id": "calib", "Message": calibration_body}]
    )
    _drain_until(ctx, queue_url, {calibration_body})

    sibling_body = f"{run_id}-sibling"
    tainted_body = f"{run_id}-tainted"
    code, message = _error(
        lambda: sns.publish_batch(
            TopicArn=topic_arn,
            PublishBatchRequestEntries=[
                {"Id": "clean", "Message": sibling_body},
                {
                    "Id": "tainted",
                    "Message": tainted_body,
                    "MessageAttributes": {
                        "AWS.ReservedTag": {"DataType": "String", "StringValue": "x"}
                    },
                },
            ],
        )
    )
    assert (code, message) == _REFUSED, f"expected {_REFUSED!r}, got {(code, message)!r}"

    # A marker published after the refused batch bounds its absence: once the marker is
    # drained, neither entry of the refused batch may have been delivered.
    marker_body = f"{run_id}-marker"
    sns.publish_batch(
        TopicArn=topic_arn, PublishBatchRequestEntries=[{"Id": "marker", "Message": marker_body}]
    )
    before_marker = _drain_until(ctx, queue_url, {marker_body})
    leaked = [m for m in before_marker if m in (sibling_body, tainted_body)]
    assert leaked == [], (
        f"the refused batch must deliver no entry, but {leaked!r} arrived before the marker"
    )

    # Repair: the clean entry alone, followed by a second marker, arrives exactly once.
    resp = sns.publish_batch(
        TopicArn=topic_arn, PublishBatchRequestEntries=[{"Id": "clean", "Message": sibling_body}]
    )
    assert resp["Failed"] == [], f"expected the repaired batch to succeed, got {resp['Failed']!r}"
    assert [r["Id"] for r in resp["Successful"]] == ["clean"], (
        f"expected one Successful entry 'clean', got {resp['Successful']!r}"
    )
    after_body = f"{run_id}-after"
    sns.publish_batch(
        TopicArn=topic_arn, PublishBatchRequestEntries=[{"Id": "after", "Message": after_body}]
    )
    seen = _drain_until(ctx, queue_url, {sibling_body, after_body})
    counts = (seen.count(sibling_body), seen.count(tainted_body))
    assert counts == (1, 0), (
        f"expected the repaired entry once and the tainted entry never, got "
        f"(sibling, tainted) = {counts!r} in {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
