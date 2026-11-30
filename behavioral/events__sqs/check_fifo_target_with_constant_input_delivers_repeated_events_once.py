"""fifo-target-with-constant-input-delivers-repeated-events-once."""
from __future__ import annotations

import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-target-with-constant-input-delivers-repeated-events-once"
GROUP = "fifo-target"
SERVICES = ["events", "sqs"]

_SOURCE = "sim2real.fifo-const"
_CONSTANT = '{"signal":"refresh-cache"}'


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


def _fifo_queue(ctx, sqs, name: str, rule_arn: str) -> tuple[str, str]:
    """A content-deduplicated FIFO queue whose policy lets the rule send to it; (url, arn)."""
    url = sqs.create_queue(
        QueueName=name,
        Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "true"},
        tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    return url, arn


def _receive(sqs, url: str) -> list:
    """One short receive; returns (body, dedup id) pairs and deletes what it read."""
    resp = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
        MessageSystemAttributeNames=["MessageDeduplicationId"],
    )
    out = []
    for msg in resp.get("Messages", []):
        out.append((msg["Body"], msg["Attributes"]["MessageDeduplicationId"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A FIFO target given a constant Input sends the same body for every event, so content-based
    deduplication keeps one message while a full-envelope twin on the same rule receives each event.
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-fifoconst-bus-")
    rule = ctx.unique_name("sim2real-fifoconst-rule-")

    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    rule_arn = ev.put_rule(
        Name=rule, EventBusName=bus, EventPattern=json.dumps({"source": [_SOURCE]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    const_url, const_arn = _fifo_queue(ctx, sqs, ctx.unique_name("sim2real-fifoconst-c-") + ".fifo", rule_arn)
    full_url, full_arn = _fifo_queue(ctx, sqs, ctx.unique_name("sim2real-fifoconst-f-") + ".fifo", rule_arn)
    put = ev.put_targets(Rule=rule, EventBusName=bus, Targets=[
        {"Id": "constant", "Arn": const_arn, "Input": _CONSTANT, "SqsParameters": {"MessageGroupId": "g"}},
        {"Id": "envelope", "Arn": full_arn, "SqsParameters": {"MessageGroupId": "g"}},
    ])
    ctx.on_cleanup(_teardown(
        lambda: ev.remove_targets(Rule=rule, EventBusName=bus, Ids=["constant", "envelope"]),
        "ResourceNotFoundException",
    ))
    assert put["FailedEntryCount"] == 0, f"PutTargets failed entries: {put['FailedEntryCount']!r}"

    sent: list = []
    envelope_ids: set = set()
    constant_msgs: list = []
    latency = 0.0
    # A rule this new may not route yet, so fresh events are sent until the envelope twin has two
    # distinct events and the constant target has delivered at least once.
    for n in range(10):
        start = time.monotonic()
        resp = ev.put_events(Entries=[{
            "EventBusName": bus, "Source": _SOURCE, "DetailType": "cache.stale",
            "Detail": json.dumps({"seq": n}),
        }])
        assert resp["FailedEntryCount"] == 0, f"PutEvents refused the entry: {resp['Entries']!r}"
        event_id = resp["Entries"][0]["EventId"]
        sent.append(event_id)
        while time.monotonic() - start < 15.0 and event_id not in envelope_ids:
            envelope_ids.update(json.loads(b)["id"] for b, _ in _receive(sqs, full_url))
            constant_msgs.extend(_receive(sqs, const_url))
        latency = max(latency, time.monotonic() - start)
        if len(envelope_ids) >= 2 and constant_msgs:
            break
    assert len(envelope_ids) >= 2, f"the envelope twin received {len(envelope_ids)} distinct event(s)"
    assert envelope_ids <= set(sent), "the envelope twin received an event id no PutEvents returned"

    deadline = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < deadline:
        constant_msgs.extend(_receive(sqs, const_url))
    assert len(constant_msgs) == 1, (
        f"the constant-input queue received {len(constant_msgs)} message(s) for "
        f"{len(envelope_ids)} delivered events, expected exactly 1"
    )
    body, dedup_id = constant_msgs[0]
    assert json.loads(body) == json.loads(_CONSTANT), f"constant target delivered {body!r}"
    assert dedup_id == hashlib.sha256(body.encode("utf-8")).hexdigest(), (
        f"deduplication id {dedup_id!r} is not the SHA-256 of the constant body"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
