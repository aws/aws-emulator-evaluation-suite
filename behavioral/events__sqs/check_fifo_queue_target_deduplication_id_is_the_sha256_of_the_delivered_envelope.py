"""fifo-queue-target-deduplication-id-is-the-sha256-of-the-delivered-envelope."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-queue-target-deduplication-id-is-the-sha256-of-the-delivered-envelope"
GROUP = "fifo-target"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.fifo-dedup"
_GROUP_ID = "ledger-7"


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


def _drain_ids(sqs, url: str, want: set, budget_s: float) -> dict:
    """Receive until every event id in ``want`` arrived or ``budget_s`` passed; map id -> (body, attrs)."""
    got: dict = {}
    deadline = time.monotonic() + budget_s
    while not want <= set(got) and time.monotonic() < deadline:
        resp = sqs.receive_message(
            QueueUrl=url,
            MaxNumberOfMessages=10,
            WaitTimeSeconds=5,
            MessageSystemAttributeNames=["MessageDeduplicationId", "MessageGroupId"],
        )
        for msg in resp.get("Messages", []):
            event_id = json.loads(msg["Body"])["id"]
            got[event_id] = (msg["Body"], msg["Attributes"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return got


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule delivering to a FIFO queue with content-based deduplication sends each event under its
    group id with the SHA-256 of the delivered body as its deduplication id, so two events with an
    identical detail both arrive.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-fifodd-bus-")
    rule = ctx.unique_name("sim2real-fifodd-rule-")
    queue = ctx.unique_name("sim2real-fifodd-q-") + ".fifo"

    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    rule_arn = ev.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    url = sqs.create_queue(
        QueueName=queue,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})

    put = ev.put_targets(
        Rule=rule,
        EventBusName=bus,
        Targets=[{"Id": "fifo", "Arn": queue_arn, "SqsParameters": {"MessageGroupId": _GROUP_ID}}],
    )
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntryCount']!r}"
    ctx.on_cleanup(
        _teardown(lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["fifo"]), "ResourceNotFoundException")
    )

    detail = json.dumps({"invoice": "inv-118", "amount": 42})
    sent: set = set()
    received: dict = {}
    # A rule or target this new may not match yet, so a fresh identical pair is sent until both
    # events of one pair arrive.
    for _ in range(8):
        resp = ev.put_events(Entries=[
            {"EventBusName": bus, "Source": _SOURCE, "DetailType": "invoice.issued", "Detail": detail},
            {"EventBusName": bus, "Source": _SOURCE, "DetailType": "invoice.issued", "Detail": detail},
        ])
        assert resp["FailedEntryCount"] == 0, f"PutEvents refused entries: {resp['Entries']!r}"
        pair = {e["EventId"] for e in resp["Entries"]}
        sent |= pair
        received.update(_drain_ids(sqs, url, pair, 20.0))
        if pair <= set(received):
            break
    assert pair <= set(received), f"no identical pair was delivered whole; {len(received)} of {len(sent)} event(s) arrived"
    assert set(received) <= sent, f"{len(set(received) - sent)} message(s) arrived that no PutEvents sent"

    dedup_ids = set()
    for event_id, (body, attrs) in received.items():
        envelope = json.loads(body)
        assert envelope["detail"] == json.loads(detail), f"delivered detail {envelope['detail']!r}"
        assert attrs["MessageGroupId"] == _GROUP_ID, (
            f"MessageGroupId {attrs['MessageGroupId']!r}, expected {_GROUP_ID!r}"
        )
        want = hashlib.sha256(body.encode("utf-8")).hexdigest()
        assert attrs["MessageDeduplicationId"] == want, (
            f"MessageDeduplicationId {attrs['MessageDeduplicationId']!r} is not the SHA-256 {want!r} "
            "of the delivered body"
        )
        dedup_ids.add(attrs["MessageDeduplicationId"])
    assert len(dedup_ids) == len(received), (
        f"{len(received)} delivered events share {len(dedup_ids)} deduplication id(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
