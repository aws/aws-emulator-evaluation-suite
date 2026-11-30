"""publish-batch-entry-subject-over-100-characters-fails-alone-and-its-sibling-is-delivered."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-batch-entry-subject-over-100-characters-fails-alone-and-its-sibling-is-delivered"
GROUP = "publish-batch-partial-failure"
SERVICES = ["sns"]

_TAG = [{"Key": "sim2real", "Value": "sns-batch-subject-entry"}]
_ID_PATTERN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _wire_queue(ctx, sns, sqs, topic_arn: str) -> str:
    """A queue subscribed to ``topic_arn`` with envelope delivery; returns its URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-subjq-"),
                           tags={"sim2real": "sns-batch-subject-entry"})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return url


def _drain(sqs, url: str) -> list[dict]:
    """Envelopes now in the queue, each deleted once read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    for m in got:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [json.loads(m["Body"]) for m in got]


def _queue_depth(sqs, url: str) -> tuple[int, int]:
    """(visible, not visible) message counts, re-read up to ten times until both are zero."""
    wanted = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"]
    for tries in range(10):
        a = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=wanted)["Attributes"]
        depth = (int(a[wanted[0]]), int(a[wanted[1]]))
        if depth == (0, 0):
            break
        time.sleep(2 + tries)
    return depth


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A PublishBatch entry whose Subject runs to 101 characters is reported in Failed with
    InvalidParameter while its 100-character sibling is accepted and delivered with that Subject.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-subjt-"), Tags=_TAG)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url = _wire_queue(ctx, sns, sqs, topic_arn)

    run_id = ctx.unique_name("sim2real-subj-")
    at_limit = ("Headline " + run_id + " " + "h" * 100)[:100]
    over = at_limit + "x"
    kept_body, dropped_body = f"{run_id} kept", f"{run_id} dropped"

    resp = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=[
        {"Id": "fits", "Message": kept_body, "Subject": at_limit},
        {"Id": "overlong", "Message": dropped_body, "Subject": over},
    ])
    failed = resp["Failed"]
    assert failed == [{"Id": "overlong", "Code": "InvalidParameter",
                       "Message": "Invalid parameter: Subject", "SenderFault": True}], (
        f"expected one sender-fault InvalidParameter row for the 101-character Subject, got {failed!r}"
    )
    accepted = resp["Successful"]
    assert [e["Id"] for e in accepted] == ["fits"], (
        f"expected only the 100-character entry accepted, got {accepted!r}"
    )
    message_id = accepted[0]["MessageId"]
    assert _ID_PATTERN.fullmatch(message_id), (
        f"the accepted entry's MessageId (length {len(message_id)}) is not a lowercase UUID"
    )

    # The accepted sibling's delivery is the positive control and sizes the absence window.
    seen: list[dict] = []
    start = time.monotonic()
    while not any(e.get("MessageId") == message_id for e in seen):
        assert time.monotonic() - start < 120, (
            f"the accepted entry never reached the queue; saw {[e.get('Message') for e in seen]!r}"
        )
        seen.extend(_drain(sqs, url))
    latency = time.monotonic() - start
    delivered = next(e for e in seen if e.get("MessageId") == message_id)
    assert (delivered.get("Message"), delivered.get("Subject")) == (kept_body, at_limit), (
        f"delivered envelope carried Message {delivered.get('Message')!r} and Subject "
        f"{delivered.get('Subject')!r}; expected {kept_body!r} and the 100-character Subject"
    )

    window = max(10.0, 3 * latency)
    deadline = time.monotonic() + window
    while time.monotonic() < deadline:
        seen.extend(_drain(sqs, url))
    leaked = [e.get("Message") for e in seen if e.get("Message") == dropped_body]
    assert leaked == [], f"the failed entry was delivered anyway: {leaked!r}"
    ids = {e.get("MessageId") for e in seen}
    assert ids == {message_id}, (
        f"expected deliveries of the accepted entry only, got bodies "
        f"{sorted({e.get('Message') for e in seen})!r}"
    )
    # Nothing read was left behind, so a late delivery of the failed entry would show as depth.
    depth = _queue_depth(sqs, url)
    assert depth == (0, 0), f"queue depth (visible, not visible) is {depth!r}, expected (0, 0)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
