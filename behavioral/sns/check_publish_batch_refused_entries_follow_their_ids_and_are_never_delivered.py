"""publish-batch-refused-entries-follow-their-ids-and-are-never-delivered."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-batch-refused-entries-follow-their-ids-and-are-never-delivered"
GROUP = "publish-semantics"
SERVICES = ["sns"]

_TAG = "publish-batch-partial"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue_for(ctx, topic_arn: str) -> tuple[str, str]:
    """A tagged SQS queue that only this topic may send to; returns (url, arn)."""
    sqs = ctx.client("sqs")
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-pbq-"), tags={"sim2real": _TAG}
    )["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _wait_confirmed(sns, sub_arn: str, budget_s: float = 60.0) -> None:
    """Poll until the queue subscription no longer reports a pending confirmation."""
    deadline = time.monotonic() + budget_s
    while True:
        attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
        if attrs.get("PendingConfirmation") == "false":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"subscription still pending after {budget_s}s: {attrs!r}")
        time.sleep(1)


def _receive(sqs, url: str) -> list[dict]:
    """One short receive; returns the SNS envelopes it drained."""
    got = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1).get(
        "Messages", []
    ):
        got.append(json.loads(msg["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _collect(sqs, url: str, bodies: set[str], budget_s: float = 90.0) -> tuple[float, list[dict]]:
    """Receive until every body in ``bodies`` arrived; returns (seconds, every envelope seen)."""
    start = time.monotonic()
    seen: list[dict] = []
    while not bodies <= {e.get("Message") for e in seen}:
        if time.monotonic() - start > budget_s:
            raise AssertionError(
                f"after {budget_s}s only {sorted(e.get('Message') for e in seen)!r} arrived; "
                f"expected {sorted(bodies)!r}"
            )
        seen.extend(_receive(sqs, url))
    return time.monotonic() - start, seen


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(1)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:eventing", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """PublishBatch lists each refused entry at Failed under that entry's own Id, wherever it sits,
    while each accepted entry reaches subscribers with the MessageId the batch returned for it;
    no refused body is delivered until the entry is repaired.
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    marker = ctx.unique_name("m")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-behav-pbt-"), Tags=[{"Key": "sim2real", "Value": _TAG}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    queue_url, queue_arn = _queue_for(ctx, topic_arn)
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub_arn: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    _wait_confirmed(sns, sub_arn)

    accepted = {
        "alpha-kept": f"{marker} alpha accepted",
        "kilo-kept": f"{marker} kilo accepted",
        "yankee-kept": f"{marker} yankee accepted",
    }
    unparsable = f"{marker} bravo is not a JSON object"
    long_subject_body = f"{marker} mike carries a long subject"
    # Ids are out of lexical order and refusals sit at the first, third and fifth positions, so
    # a Failed list matched by position or by sorted Id would name the wrong defect.
    entries = [
        {"Id": "zulu-blank", "Message": ""},
        {"Id": "alpha-kept", "Message": accepted["alpha-kept"]},
        {"Id": "mike-subject", "Message": long_subject_body, "Subject": "s" * 101},
        {"Id": "kilo-kept", "Message": accepted["kilo-kept"]},
        {"Id": "bravo-structure", "Message": unparsable, "MessageStructure": "json"},
        {"Id": "yankee-kept", "Message": accepted["yankee-kept"]},
    ]
    answer = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=entries)

    failed = {f["Id"]: f for f in answer.get("Failed", [])}
    expected_failed = {
        "zulu-blank": ("InvalidParameter", "Invalid parameter: Empty message", True),
        "mike-subject": ("InvalidParameter", "Invalid parameter: Subject", True),
        "bravo-structure": (
            "InvalidParameter",
            "Invalid parameter: Message Structure - JSON message body failed to parse",
            True,
        ),
    }
    got_failed = {i: (f["Code"], f.get("Message"), f["SenderFault"]) for i, f in failed.items()}
    assert got_failed == expected_failed, (
        f"Failed entries by Id: expected {expected_failed!r}, got {got_failed!r}"
    )
    message_ids = {s["Id"]: s["MessageId"] for s in answer["Successful"]}
    assert set(message_ids) == set(accepted), (
        f"Successful Ids: expected {sorted(accepted)!r}, got {sorted(message_ids)!r}"
    )
    assert len(set(message_ids.values())) == len(accepted), (
        f"accepted entries share a MessageId: {sorted(message_ids.values())!r}"
    )

    latency, envelopes = _collect(sqs, queue_url, set(accepted.values()))
    late = _absent_for(lambda: _receive(sqs, queue_url), latency)
    delivered = {e.get("Message"): e.get("MessageId") for e in envelopes + late}
    expected_delivered = {accepted[i]: message_ids[i] for i in accepted}
    assert delivered == expected_delivered, (
        f"delivered body -> MessageId: expected only the accepted entries {expected_delivered!r}, "
        f"got {delivered!r}"
    )

    repaired_bodies = {
        "zulu-blank": f"{marker} zulu now has a body",
        "mike-subject": long_subject_body,
        "bravo-structure": f"{marker} bravo default text",
    }
    repaired = sns.publish_batch(TopicArn=topic_arn, PublishBatchRequestEntries=[
        {"Id": "zulu-blank", "Message": repaired_bodies["zulu-blank"]},
        {"Id": "mike-subject", "Message": long_subject_body, "Subject": "s" * 100},
        {"Id": "bravo-structure", "MessageStructure": "json",
         "Message": json.dumps({"default": repaired_bodies["bravo-structure"]})},
    ])
    assert repaired.get("Failed", []) == [], f"the repaired entries were refused: {repaired['Failed']!r}"
    fixed_ids = {s["Id"]: s["MessageId"] for s in repaired["Successful"]}
    assert set(fixed_ids) == set(repaired_bodies), (
        f"repaired Successful Ids: expected {sorted(repaired_bodies)!r}, got {sorted(fixed_ids)!r}"
    )
    _, after = _collect(sqs, queue_url, set(repaired_bodies.values()))
    delivered_fixed = {e.get("Message"): e.get("MessageId") for e in after}
    expected_fixed = {repaired_bodies[i]: fixed_ids[i] for i in repaired_bodies}
    assert delivered_fixed == expected_fixed, (
        f"repaired body -> MessageId: expected {expected_fixed!r}, got {delivered_fixed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
