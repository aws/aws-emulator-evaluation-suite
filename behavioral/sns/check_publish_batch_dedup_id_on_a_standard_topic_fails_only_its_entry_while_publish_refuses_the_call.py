"""publish-batch-dedup-id-on-a-standard-topic-fails-only-its-entry-while-publish-refuses-the-call."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = ("publish-batch-dedup-id-on-a-standard-topic-fails-only-its-entry-while-publish-"
         "refuses-the-call")
GROUP = "publish-batch-partial-failure"
SERVICES = ["sns"]

_KIND = "sns-std-dedup-entry"
_DEDUP_MESSAGE = ("Invalid parameter: MessageDeduplicationId Reason: The request includes "
                  "MessageDeduplicationId parameter that is not valid for this topic type")
_ID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _undo(fn, *absent_codes: str):
    """Wrap a delete so it raises unless the error says the resource is already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _listen(ctx, sns, sqs, topic_arn: str) -> str:
    """Subscribe a new queue to the topic, open to this topic only; returns its URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-dedupq-"),
                           tags={"sim2real": _KIND})["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]})})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_undo(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return url


def _pull(sqs, url: str) -> list[dict]:
    """Notifications waiting in the queue, removed as they are read."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in msgs]


def _backlog(sqs, url: str) -> tuple[str, str]:
    """Visible and in-flight counts once they read zero, or the last pair after ten reads."""
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    for attempt in range(10):
        attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
        pair = (attrs[names[0]], attrs[names[1]])
        if pair == ("0", "0"):
            break
        time.sleep(2 + attempt)
    return pair


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a standard topic, Publish with a MessageDeduplicationId is refused outright while the
    same call without it delivers; in PublishBatch that entry is reported in Failed and its sibling
    delivers.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-dedupt-"),
                                 Tags=[{"Key": "sim2real", "Value": _KIND}])["TopicArn"]
    ctx.on_cleanup(_undo(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url = _listen(ctx, sns, sqs, topic_arn)

    tag = ctx.unique_name("sim2real-dedup-")
    single_body, plain_body, batched_body = f"{tag} single", f"{tag} plain", f"{tag} batched"
    direct_body = f"{tag} direct"

    direct_id = sns.publish(TopicArn=topic_arn, Message=direct_body)["MessageId"]
    assert _ID_SHAPE.fullmatch(direct_id), (
        f"Publish without a MessageDeduplicationId returned a MessageId of length "
        f"{len(direct_id)} that is not a lowercase UUID"
    )
    got = _refusal(lambda: sns.publish(TopicArn=topic_arn, Message=single_body,
                                       MessageDeduplicationId=f"{tag}-one"))
    assert got == ("InvalidParameter", _DEDUP_MESSAGE), (
        f"Publish with a MessageDeduplicationId on a standard topic gave {got!r}"
    )

    result = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=[
        {"Id": "plain", "Message": plain_body},
        {"Id": "with-dedup", "Message": batched_body, "MessageDeduplicationId": f"{tag}-two"},
    ])
    assert result["Failed"] == [{"Id": "with-dedup", "Code": "InvalidParameter",
                                 "Message": _DEDUP_MESSAGE, "SenderFault": True}], (
        f"expected one Failed row for the entry carrying a MessageDeduplicationId, "
        f"got {result['Failed']!r}"
    )
    assert [r["Id"] for r in result["Successful"]] == ["plain"], (
        f"expected the plain entry alone in Successful, got {result['Successful']!r}"
    )
    plain_id = result["Successful"][0]["MessageId"]
    assert _ID_SHAPE.fullmatch(plain_id), (
        f"the plain batch entry's MessageId (length {len(plain_id)}) is not a lowercase UUID"
    )
    assert plain_id != direct_id, "the batch entry and the direct Publish share one MessageId"

    # Both accepted messages arriving is the control; neither refused message may follow them.
    arrived: list[dict] = []
    t0 = time.monotonic()
    while not {direct_id, plain_id} <= {a.get("MessageId") for a in arrived}:
        assert time.monotonic() - t0 < 120, (
            f"the accepted messages did not both arrive within 120 s; queue held {arrived!r}"
        )
        arrived.extend(_pull(sqs, url))
    lag = time.monotonic() - t0
    end = time.monotonic() + max(10.0, 3 * lag)
    while time.monotonic() < end:
        arrived.extend(_pull(sqs, url))
    bodies = sorted({(a.get("MessageId"), a.get("Message")) for a in arrived})
    expected = sorted({(direct_id, direct_body), (plain_id, plain_body)})
    assert bodies == expected, (
        f"only {direct_body!r} and {plain_body!r} should be delivered, each under its own "
        f"MessageId; the queue received {[b for _, b in bodies]!r}"
    )
    # Every receipt was deleted, so a refused message delivered late would still be counted.
    left = _backlog(sqs, url)
    assert left == ("0", "0"), (
        f"the queue still counts (visible, in flight) = {left!r} after both accepted "
        f"messages were consumed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
