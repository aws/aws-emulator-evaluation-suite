"""events-rule-equals-ignore-case-withholds-values-that-differ-beyond-case."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "events-rule-equals-ignore-case-withholds-values-that-differ-beyond-case"
GROUP = "event-pattern-delivery"
SERVICES = ["events", "sqs"]

# The pattern's matcher, applied under the run's own source.
MATCHER = {"detail": {"status": [{"equals-ignore-case": "order-shipped"}]}}

# case label -> (detail fields beside the label, whether the matcher accepts the event)
CASES = {
    "upper-case": ({"status": "ORDER-SHIPPED"}, True),
    "mixed-case": ({"status": "Order-Shipped"}, True),
    "longer": ({"status": "order-shipped-late"}, False),
    "shorter": ({"status": "order-shippe"}, False),
    "space-for-hyphen": ({"status": "order shipped"}, False),
    "leading-space": ({"status": " ORDER-SHIPPED"}, False),
    "inside-array": ({"status": ["Order-Shipped", "x"]}, True),
    "not-in-array": ({"status": ["order-shipped-late"]}, False),
}

_DETAIL_TYPE = "order report"


def _gone(undo, *codes: str):
    """Teardown that ignores only the named not-found codes and raises on anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _envelope(ctx, source: str, detail: dict) -> dict:
    """A complete event as a rule sees it, for TestEventPattern."""
    return {
        "id": "6f1e2d3c-0000-4000-8000-00000000abcd",
        "version": "0",
        "detail-type": _DETAIL_TYPE,
        "source": source,
        "account": ctx.account,
        "time": "2026-01-01T00:00:00Z",
        "region": ctx.region,
        "resources": [],
        "detail": detail,
    }


def _drain(sqs, url: str) -> list[dict]:
    """One short receive; every message read is deleted and returned parsed."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    out = []
    for m in got.get("Messages", []):
        out.append(json.loads(m["Body"]))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


def _queue_counts(sqs, url: str) -> tuple[int, int]:
    """The queue's own visible and in-flight message counts."""
    attrs = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=[
        "ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"])["Attributes"]
    return (int(attrs["ApproximateNumberOfMessages"]),
            int(attrs["ApproximateNumberOfMessagesNotVisible"]))


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule with equals-ignore-case withholds events whose value differs by more than letter case
    (longer, shorter, another separator, a leading space) while it delivers casing variants and an
    array holding one, and TestEventPattern gives the same verdict for each event.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    ev = ctx.client("events")
    sqs = ctx.client("sqs")
    bus = ctx.unique_name("sim2real-xsvc-eic-")
    source = ctx.unique_name("sim2real.ignorecase-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-eic-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone(lambda: sqs.delete_queue(QueueUrl=url),
                         "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]

    ev.create_event_bus(Name=bus, Tags=tag)
    ctx.on_cleanup(_gone(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    patterns = {"control": {"source": [source]}, "test": {"source": [source], **MATCHER}}
    rule_arns = {}
    for role, pattern in patterns.items():
        name = f"{bus}-{role}"
        rule_arns[role] = ev.put_rule(Name=name, EventBusName=bus, Tags=tag,
                                      EventPattern=json.dumps(pattern))["RuleArn"]
        ctx.on_cleanup(_gone(lambda n=name: ev.delete_rule(Name=n, EventBusName=bus),
                             "ResourceNotFoundException"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": sorted(rule_arns.values())}},
        }],
    })})

    for role in patterns:
        name = f"{bus}-{role}"
        resp = ev.put_targets(Rule=name, EventBusName=bus, Targets=[{
            "Id": "queue",
            "Arn": queue_arn,
            "InputTransformer": {
                "InputPathsMap": {"case": "$.detail.case"},
                "InputTemplate": '{"rule": "%s", "case": <case>}' % role,
            },
        }])
        assert resp["FailedEntryCount"] == 0, f"PutTargets failed: {resp['FailedEntries']!r}"
        ctx.on_cleanup(_gone(lambda n=name: ev.remove_targets(Rule=n, EventBusName=bus,
                                                               Ids=["queue"]),
                             "ResourceNotFoundException"))

    verdicts = {}
    for case, (fields, _want) in CASES.items():
        event = _envelope(ctx, source, {"case": case, **fields})
        verdicts[case] = ev.test_event_pattern(EventPattern=json.dumps(patterns["test"]),
                                               Event=json.dumps(event))["Result"]
    expected = {case for case, (_f, want) in CASES.items() if want}
    tep_wrong = {c: v for c, v in verdicts.items() if v is not (c in expected)}
    assert tep_wrong == {}, f"TestEventPattern disagreed with the documented match: {tep_wrong!r}"

    # A warm-up event through the control rule proves the wiring and measures delivery latency.
    seen: list[dict] = []
    started = time.monotonic()
    deadline = started + 150
    put = ev.put_events(Entries=[{"Source": source, "DetailType": _DETAIL_TYPE, "EventBusName": bus,
                                  "Detail": json.dumps({"case": "warm-up"})}])
    assert put["FailedEntryCount"] == 0, f"PutEvents refused the warm-up: {put['Entries']!r}"
    while not any(m.get("case") == "warm-up" for m in seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"warm-up never reached the queue; saw {seen!r}")
        seen.extend(_drain(sqs, url))
    latency = time.monotonic() - started

    put = ev.put_events(Entries=[
        {"Source": source, "DetailType": _DETAIL_TYPE, "EventBusName": bus,
         "Detail": json.dumps({"case": case, **fields})}
        for case, (fields, _want) in CASES.items()
    ])
    assert put["FailedEntryCount"] == 0, f"PutEvents refused entries: {put['Entries']!r}"

    seen = []
    deadline = time.monotonic() + 150
    while not set(CASES) <= {m["case"] for m in seen if m.get("rule") == "control"}:
        if time.monotonic() > deadline:
            raise AssertionError(f"the match-all control did not deliver every event; saw {seen!r}")
        seen.extend(_drain(sqs, url))
    # Hold for a window sized from the measured latency so a late test-rule delivery is seen.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.extend(_drain(sqs, url))

    delivered = {m["case"] for m in seen if m.get("rule") == "test"}
    assert delivered == expected, (
        f"rule delivered {sorted(delivered)!r}, expected exactly {sorted(expected)!r}")
    unknown = [m for m in seen if m.get("rule") not in ("control", "test")]
    assert unknown == [], f"queue held messages from neither rule: {unknown!r}"

    # The queue itself must also read empty once every delivery was consumed: its counters
    # settle to zero and a final long-poll receive returns nothing.
    counts = _queue_counts(sqs, url)
    settle_end = time.monotonic() + 60
    while counts != (0, 0) and time.monotonic() < settle_end:
        time.sleep(2)
        counts = _queue_counts(sqs, url)
    assert counts == (0, 0), f"queue still counts (visible, in flight) = {counts!r} after the window"
    late = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    late_bodies = [json.loads(m["Body"]) for m in late.get("Messages", [])]
    assert late_bodies == [], f"a final receive still found messages: {late_bodies!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
