"""anything-but-excludes-only-values-of-its-operand-type."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-excludes-only-values-of-its-operand-type"
GROUP = "event-pattern-grammar"
SERVICES = ["events"]

SOURCE = "sim2real.climate"

# Each rule judges only its own detail-type, so one queue tells the verdicts apart.
PATTERNS = {
    "ReadingStringOperand": {"detail": {"level": [{"anything-but": "7"}]}},
    "ReadingNumberOperand": {"detail": {"level": [{"anything-but": 7}]}},
}

# (detail-type, JSON text at detail.level or None to leave it out, delivered?)
CASES = [
    ("ReadingStringOperand", None, False),
    ("ReadingStringOperand", '"7"', False),
    ("ReadingStringOperand", '"8"', True),
    ("ReadingStringOperand", "7", True),
    ("ReadingStringOperand", "null", True),
    ("ReadingStringOperand", "true", True),
    ("ReadingStringOperand", '["7"]', False),
    ("ReadingStringOperand", '["7", "9"]', True),
    ("ReadingNumberOperand", None, False),
    ("ReadingNumberOperand", "7", False),
    ("ReadingNumberOperand", "7.0", False),
    ("ReadingNumberOperand", "7.00", False),
    ("ReadingNumberOperand", "7e0", False),
    ("ReadingNumberOperand", "0.7e1", False),
    ("ReadingNumberOperand", "70e-1", False),
    ("ReadingNumberOperand", "8", True),
    ("ReadingNumberOperand", '"7"', True),
    ("ReadingNumberOperand", "null", True),
    ("ReadingNumberOperand", "[7, 7]", False),
    ("ReadingNumberOperand", "[7, 8]", True),
]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _detail_text(case: str, level: str | None) -> str:
    if level is None:
        return '{"case": "' + case + '", "unit": "C"}'
    return '{"case": "' + case + '", "level": ' + level + "}"


def _event_text(ctx, detail_type: str, detail: str) -> str:
    head = json.dumps({
        "id": "6f2e9a41-0c3d-4b8e-a1f7-2d5c8e9b0a13", "version": "0", "detail-type": detail_type,
        "source": SOURCE, "account": ctx.account, "time": "2025-06-07T08:09:10Z",
        "region": ctx.region, "resources": [],
    })
    return head[:-1] + ', "detail": ' + detail + "}"


def _sink_queue(ctx, sqs, rules_arn_prefix: str) -> tuple[str, str]:
    """A queue of the check's own that only rules on the check's own bus may send to."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-abut-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnLike": {"aws:SourceArn": rules_arn_prefix + "*"}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _routed_rule(ctx, events, bus: str, pattern: dict, queue_arn: str) -> None:
    name = ctx.unique_name("sim2real-abut-rule-")
    events.put_rule(Name=name, EventBusName=bus, EventPattern=json.dumps(pattern),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=name, EventBusName=bus),
                             "ResourceNotFoundException"))
    out = events.put_targets(Rule=name, EventBusName=bus, Targets=[{"Id": "sink", "Arn": queue_arn}])
    ctx.on_cleanup(_teardown(
        lambda: events.remove_targets(Rule=name, EventBusName=bus, Ids=["sink"]),
        "ResourceNotFoundException"))
    assert out["FailedEntryCount"] == 0, f"PutTargets refused the queue: {out['FailedEntries']!r}"


def _arrivals(sqs, url: str, wait_s: int) -> set:
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=wait_s).get("Messages", [])
    return {json.loads(m["Body"])["detail"]["case"] for m in msgs}


def _collect(ctx, sqs, url: str, wanted: set) -> set:
    """Case ids the queue receives: polled until every wanted one arrived, then drained twice more."""
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else min(240.0, left - 60.0))
    got: set = set()
    while not wanted <= got:
        if time.monotonic() > deadline:
            raise AssertionError(f"matching events never arrived: {sorted(wanted - got)!r}")
        got |= _arrivals(sqs, url, 1)
    # Every non-match rode in the same PutEvents burst as the matches its rule already delivered;
    # these last long polls only catch a straggler from that burst.
    for _ in range(2):
        got |= _arrivals(sqs, url, 2)
    return got


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule with a string `anything-but` operand delivers every event but those carrying that
    string, and one with a numeric operand every event but those carrying that number in any JSON
    notation; other types, and arrays holding another value, are delivered, a missing field never.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-abut-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    url, queue_arn = _sink_queue(ctx, sqs, bus_arn.replace(":event-bus/", ":rule/", 1) + "/")
    for detail_type, fragment in PATTERNS.items():
        _routed_rule(ctx, events, bus, {"detail-type": [detail_type], **fragment}, queue_arn)

    cases = {f"c{i}": (dt, _detail_text(f"c{i}", level), want)
             for i, (dt, level, want) in enumerate(CASES)}
    entries = [{"Source": SOURCE, "DetailType": dt, "Detail": text, "EventBusName": bus}
               for dt, text, _ in cases.values()]
    for start in range(0, len(entries), 10):
        put = events.put_events(Entries=entries[start:start + 10])
        assert put["FailedEntryCount"] == 0, f"PutEvents refused entries: {put['Entries']!r}"

    wanted = {case for case, (_, _, want) in cases.items() if want}
    got = _collect(ctx, sqs, url, wanted)
    wrong = [{"rule": dt, "detail": text, "delivered": case in got, "expected": want}
             for case, (dt, text, want) in cases.items() if (case in got) != want]
    assert wrong == [], f"anything-but deliveries that differ from the type-exact exclusion: {wrong!r}"

    disagree = []
    for case, (dt, text, want) in cases.items():
        pattern = json.dumps(PATTERNS[dt])
        result = events.test_event_pattern(EventPattern=pattern, Event=_event_text(ctx, dt, text))
        if result["Result"] is not want:
            disagree.append({"pattern": pattern, "detail": text, "result": result["Result"]})
    assert disagree == [], f"TestEventPattern differs from what the rules delivered: {disagree!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
