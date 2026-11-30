"""suffix-matches-any-array-element-any-listed-operand-and-the-whole-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "suffix-matches-any-array-element-any-listed-operand-and-the-whole-value"
GROUP = "event-pattern-grammar"
SERVICES = ["events"]

# Each rule judges only its own detail-type, so one queue tells the verdicts apart.
PATTERNS = {
    "ExportSingle": {"detail": {"file": [{"suffix": ".csv"}]}},
    "ExportEither": {"detail": {"file": [{"suffix": ".csv"}, {"suffix": ".tsv"}]}},
    "ExportAccented": {"detail": {"file": [{"suffix": "é.txt"}]}},
    "ExportSourceIgnoreCase": {"source": [{"suffix": {"equals-ignore-case": ".LEDGER"}}]},
}

# (detail-type, detail, source, delivered?)
CASES = [
    ("ExportSingle", {"file": "q1/totals.csv"}, "sim2real.ledger", True),
    ("ExportSingle", {"file": ".csv"}, "sim2real.ledger", True),
    ("ExportSingle", {"file": ["a.json", "b.csv"]}, "sim2real.ledger", True),
    ("ExportSingle", {"file": ["a.json", "b.csv.gz"]}, "sim2real.ledger", False),
    ("ExportSingle", {"file": "r.CSV"}, "sim2real.ledger", False),
    ("ExportEither", {"file": "r.tsv"}, "sim2real.ledger", True),
    ("ExportEither", {"file": "r.csv"}, "sim2real.ledger", True),
    ("ExportEither", {"file": "r.psv"}, "sim2real.ledger", False),
    ("ExportAccented", {"file": "résumé.txt"}, "sim2real.ledger", True),
    ("ExportAccented", {"file": "resume.txt"}, "sim2real.ledger", False),
    ("ExportSourceIgnoreCase", {}, "sim2real.Ledger", True),
    ("ExportSourceIgnoreCase", {}, "sim2real.ledgers", False),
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


def _sink_queue(ctx, sqs, rules_arn_prefix: str) -> tuple[str, str]:
    """A queue of the check's own that only rules on the check's own bus may send to."""
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-suffix-q-"),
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
    name = ctx.unique_name("sim2real-suffix-rule-")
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
    """A `suffix` rule delivers an event when any array element ends with it, when any listed
    suffix fits, when the value is the suffix itself and on a multi-byte operand; plain suffix is
    case-sensitive, its equals-ignore-case form is not, and TestEventPattern agrees.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")

    bus = ctx.unique_name("sim2real-suffix-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    url, queue_arn = _sink_queue(ctx, sqs, bus_arn.replace(":event-bus/", ":rule/", 1) + "/")
    for detail_type, fragment in PATTERNS.items():
        _routed_rule(ctx, events, bus, {"detail-type": [detail_type], **fragment}, queue_arn)

    cases = {f"c{i}": (dt, {**detail, "case": f"c{i}"}, source, want)
             for i, (dt, detail, source, want) in enumerate(CASES)}
    entries = [{"Source": source, "DetailType": dt, "Detail": json.dumps(detail), "EventBusName": bus}
               for dt, detail, source, _ in cases.values()]
    for start in range(0, len(entries), 10):
        put = events.put_events(Entries=entries[start:start + 10])
        assert put["FailedEntryCount"] == 0, f"PutEvents refused entries: {put['Entries']!r}"

    wanted = {case for case, (_, _, _, want) in cases.items() if want}
    got = _collect(ctx, sqs, url, wanted)
    wrong = [{"rule": dt, "detail": detail, "source": source, "delivered": case in got,
              "expected": want}
             for case, (dt, detail, source, want) in cases.items() if (case in got) != want]
    assert wrong == [], f"suffix deliveries that differ from end-anchored matching: {wrong!r}"

    disagree = []
    for dt, detail, source, want in cases.values():
        event = json.dumps({
            "id": "b3c4d5e6-f708-4192-a3b4-c5d6e7f80912", "version": "0", "detail-type": dt,
            "source": source, "account": ctx.account, "time": "2025-09-10T11:12:13Z",
            "region": ctx.region, "resources": [], "detail": detail,
        })
        result = events.test_event_pattern(EventPattern=json.dumps(PATTERNS[dt]), Event=event)
        if result["Result"] is not want:
            disagree.append({"rule": dt, "detail": detail, "source": source,
                             "result": result["Result"]})
    assert disagree == [], f"TestEventPattern differs from what the rules delivered: {disagree!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
