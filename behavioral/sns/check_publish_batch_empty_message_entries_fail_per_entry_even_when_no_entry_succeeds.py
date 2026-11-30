"""publish-batch-empty-message-entries-fail-per-entry-even-when-no-entry-succeeds."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-batch-empty-message-entries-fail-per-entry-even-when-no-entry-succeeds"
GROUP = "publish-batch-partial-failure"
SERVICES = ["sns"]

_MARK = "sns-batch-empty-entry"
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _safe_delete(action, *not_there: str):
    """Cleanup for ``action``: any error but the named not-found codes propagates."""

    def inner() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_there:
                raise

    return inner


def _empty_row(entry_id: str) -> dict:
    return {"Id": entry_id, "Code": "InvalidParameter", "Message": "Invalid parameter: Empty message",
            "SenderFault": True}


def _inbox(ctx, sns, sqs, topic_arn: str) -> str:
    """A queue receiving this topic's notifications; returns its URL."""
    qurl = sqs.create_queue(QueueName=ctx.unique_name("sim2real-emptyq-"),
                            tags={"sim2real": _MARK})["QueueUrl"]
    ctx.on_cleanup(_safe_delete(lambda: sqs.delete_queue(QueueUrl=qurl),
                                "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    qarn = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": qarn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=qurl, Attributes={"Policy": json.dumps(doc)})
    sarn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=qarn,
                         ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_safe_delete(lambda: sns.unsubscribe(SubscriptionArn=sarn), "NotFound"))
    return qurl


def _collect(sqs, qurl: str) -> list[dict]:
    """One short receive; what it returns is deleted from the queue."""
    found = sqs.receive_message(QueueUrl=qurl, MaxNumberOfMessages=10,
                                WaitTimeSeconds=2).get("Messages", [])
    for f in found:
        sqs.delete_message(QueueUrl=qurl, ReceiptHandle=f["ReceiptHandle"])
    return [json.loads(f["Body"]) for f in found]


def _pending(sqs, qurl: str) -> dict:
    """The queue's approximate message counts, read until both are 0 or ten reads have passed."""
    keys = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    for n in range(10):
        counts = sqs.get_queue_attributes(QueueUrl=qurl, AttributeNames=keys)["Attributes"]
        if all(counts[k] == "0" for k in keys):
            break
        time.sleep(2 + n)
    return {k: counts[k] for k in keys}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Empty-Message entries are each reported in PublishBatch's Failed list, and a batch made only
    of them still answers with an empty Successful list; only the one non-empty entry is delivered.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-emptyt-"),
                                 Tags=[{"Key": "sim2real", "Value": _MARK}])["TopicArn"]
    ctx.on_cleanup(_safe_delete(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    qurl = _inbox(ctx, sns, sqs, topic_arn)

    all_bad = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=[
        {"Id": "blank-a", "Message": ""}, {"Id": "blank-b", "Message": ""},
    ])
    assert all_bad["Successful"] == [], (
        f"a batch of only empty messages reported successes: {all_bad['Successful']!r}"
    )
    rows = sorted(all_bad["Failed"], key=lambda r: r["Id"])
    assert rows == [_empty_row("blank-a"), _empty_row("blank-b")], (
        f"expected an 'Empty message' row for each entry, got {rows!r}"
    )

    body = ctx.unique_name("sim2real-empty-body-")
    mixed = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=[
        {"Id": "blank-c", "Message": ""}, {"Id": "filled", "Message": body},
    ])
    assert mixed["Failed"] == [_empty_row("blank-c")], (
        f"expected only the empty entry in Failed, got {mixed['Failed']!r}"
    )
    assert [s["Id"] for s in mixed["Successful"]] == ["filled"], (
        f"expected the non-empty entry in Successful, got {mixed['Successful']!r}"
    )
    filled_id = mixed["Successful"][0]["MessageId"]
    assert _UUID.fullmatch(filled_id), (
        f"the non-empty entry's MessageId is not a lowercase UUID (length {len(filled_id)})"
    )

    # The non-empty entry's arrival is the control; its latency sizes the window that follows.
    inbox: list[dict] = []
    first = time.monotonic()
    while filled_id not in {n.get("MessageId") for n in inbox}:
        assert time.monotonic() - first < 120, (
            f"the non-empty entry never arrived; the queue held {inbox!r}"
        )
        inbox.extend(_collect(sqs, qurl))
    waited = time.monotonic() - first
    stop = time.monotonic() + max(10.0, 3 * waited)
    while time.monotonic() < stop:
        inbox.extend(_collect(sqs, qurl))
    delivered = sorted({(n.get("MessageId") == filled_id, n.get("Message")) for n in inbox})
    assert delivered == [(True, body)], (
        f"expected only the non-empty entry delivered, got {delivered!r}"
    )
    # Received messages were deleted, so the counts expose any empty entry that arrived later.
    counts = _pending(sqs, qurl)
    assert set(counts.values()) == {"0"}, f"the queue still holds messages: {counts!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
