"""suffix-never-matches-non-string-values-or-near-miss-strings."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "suffix-never-matches-non-string-values-or-near-miss-strings"
GROUP = "event-pattern-grammar"
SERVICES = ["events"]

SOURCE = "sim2real.batchjobs"

# detail-type routed to the rule for each suffix operand at detail.code.
OPERANDS = {
    "JobEndsZero": "0",
    "JobEndsFive": "5",
    "JobEndsUe": "ue",
    "JobEndsLl": "ll",
    "JobEndsXZero": "x0",
    "JobEndsLog": ".log",
}

# (detail-type, non-string value at detail.code, its string twin that the same rule delivers)
NON_STRINGS = [
    ("JobEndsZero", 10, "10"),
    ("JobEndsFive", -2.5, "-2.5"),
    ("JobEndsUe", True, "true"),
    ("JobEndsLl", None, "null"),
    ("JobEndsZero", [10, 20], ["10", "20"]),
    ("JobEndsXZero", {"v": "x0"}, "x0"),
]

# String values that end close to, but not exactly with, ".log"; the twin "app.log" is delivered.
NEAR_MISSES = ["app.log ", "app.lo", "log", "app.log\n", "app.logs"]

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


def _pattern(operand: str) -> dict:
    return {"detail": {"code": [{"suffix": operand}]}}


def _sink_queue(ctx, sqs, rules_arn_prefix: str) -> tuple[str, str]:
    """A queue of the check's own that only rules on the check's own bus may send to."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-sufneg-q-"),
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
    name = ctx.unique_name("sim2real-sufneg-rule-")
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
            raise AssertionError(f"the string twins never arrived: {sorted(wanted - got)!r}")
        got |= _arrivals(sqs, url, 1)
    # Every refused value rode in the same PutEvents burst as the twin its rule already delivered;
    # these last long polls only catch a straggler from that burst.
    for _ in range(2):
        got |= _arrivals(sqs, url, 2)
    return got


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A `suffix` rule compares strings only: it never delivers an event whose value is a number,
    boolean, null, numeric array or an object, even one holding a string that ends with the operand,
    nor a near-miss string, while it delivers each one's string twin; TestEventPattern agrees.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-sufneg-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    url, queue_arn = _sink_queue(ctx, sqs, bus_arn.replace(":event-bus/", ":rule/", 1) + "/")
    for detail_type, operand in OPERANDS.items():
        _routed_rule(ctx, events, bus, {"detail-type": [detail_type], **_pattern(operand)}, queue_arn)

    rows = [(dt, twin, True) for dt, _, twin in NON_STRINGS] + [("JobEndsLog", "app.log", True)]
    rows += [(dt, value, False) for dt, value, _ in NON_STRINGS]
    rows += [("JobEndsLog", value, False) for value in NEAR_MISSES]
    cases = {f"c{i}": (dt, {"case": f"c{i}", "code": value}, want)
             for i, (dt, value, want) in enumerate(rows)}
    entries = [{"Source": SOURCE, "DetailType": dt, "Detail": json.dumps(detail), "EventBusName": bus}
               for dt, detail, _ in cases.values()]
    for start in range(0, len(entries), 10):
        put = events.put_events(Entries=entries[start:start + 10])
        assert put["FailedEntryCount"] == 0, f"PutEvents refused entries: {put['Entries']!r}"

    twins = {case for case, (_, _, want) in cases.items() if want}
    got = _collect(ctx, sqs, url, twins)
    matched = [{"suffix": OPERANDS[dt], "value": detail["code"]}
               for case, (dt, detail, want) in cases.items() if not want and case in got]
    assert matched == [], f"suffix rules delivered a non-string or near-miss value: {matched!r}"

    disagree = []
    for dt, detail, want in cases.values():
        event = json.dumps({
            "id": "4e5f6071-8293-4a4b-b5c6-d7e8f9012345", "version": "0", "detail-type": dt,
            "source": SOURCE, "account": ctx.account, "time": "2025-02-14T15:16:17Z",
            "region": ctx.region, "resources": [], "detail": detail,
        })
        result = events.test_event_pattern(EventPattern=json.dumps(_pattern(OPERANDS[dt])),
                                           Event=event)
        if result["Result"] is not want:
            disagree.append({"suffix": OPERANDS[dt], "value": detail["code"],
                             "result": result["Result"]})
    assert disagree == [], f"TestEventPattern differs from what the rules delivered: {disagree!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
