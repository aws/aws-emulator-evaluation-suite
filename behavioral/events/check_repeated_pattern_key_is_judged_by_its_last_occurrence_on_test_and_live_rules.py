"""repeated-pattern-key-is-judged-by-its-last-occurrence-on-test-and-live-rules."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repeated-pattern-key-is-judged-by-its-last-occurrence-on-test-and-live-rules"
GROUP = "event-pattern-grammar"
SERVICES = ["events"]

_QUEUE_GONE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")
_PREFIX_LEAF = '[{"prefix": "us-"}]'
_EXCLUDE_LEAF = '[{"anything-but": "us-east"}]'

# detail.location of each graded event -> (verdict when the prefix comes last,
#                                           verdict when the exclusion comes last)
_LOCATIONS = {
    "us-east": (True, False),
    "us-west-2": (True, True),
    "eu-west-1": (False, True),
    "US-west-2": (False, True),
}
_PRIMER = "us-west-2"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pattern_text(source: str, first: str, last: str) -> str:
    """Pattern JSON whose detail object names ``location`` twice, ``first`` then ``last``."""
    return ('{"source": [' + json.dumps(source) + '], "detail": {"location": ' + first
            + ', "location": ' + last + "}}")


def _sink(ctx, sqs, label: str) -> tuple[str, str]:
    """A queue of this run, its delete registered; returns (url, arn)."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-dupkey-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u), *_QUEUE_GONE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"]
    return url, arn


def _route(ctx, events, sqs, bus: str, label: str, pattern: str, url: str, arn: str) -> None:
    """A rule on ``bus`` with ``pattern`` that sends to the queue, which admits only that rule."""
    name = ctx.unique_name(f"sim2real-dupkey-{label}-")
    rule_arn = events.put_rule(Name=name, EventBusName=bus, EventPattern=pattern,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda n=name: events.delete_rule(Name=n, EventBusName=bus),
                             "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}}}],
    })})
    answer = events.put_targets(Rule=name, EventBusName=bus, Targets=[{"Id": "q", "Arn": arn}])
    ctx.on_cleanup(_teardown(
        lambda n=name: events.remove_targets(Rule=n, EventBusName=bus, Ids=["q"]),
        "ResourceNotFoundException"))
    assert answer["FailedEntryCount"] == 0, f"PutTargets failed: {answer['FailedEntries']!r}"


def _drain(sqs, url: str) -> set[str]:
    """Marks of the events one long poll returns; each message read is deleted."""
    msgs = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                               WaitTimeSeconds=2).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return {json.loads(m["Body"])["detail"]["mark"] for m in msgs}


def _send(events, bus: str, source: str, marks: dict) -> None:
    answer = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "site-report",
         "Detail": json.dumps({"mark": mark, "location": where})}
        for mark, where in marks.items()
    ])
    assert answer["FailedEntryCount"] == 0, f"PutEvents failed: {answer['Entries']!r}"


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A pattern naming one key twice is judged by the occurrence written last alone, so the two
    orders of the same pair select different events, on TestEventPattern and on a live rule.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.dupkey.")
    patterns = {
        "prefix-last": _pattern_text(source, _EXCLUDE_LEAF, _PREFIX_LEAF),
        "exclude-last": _pattern_text(source, _PREFIX_LEAF, _EXCLUDE_LEAF),
    }

    wrong = []
    for location, verdicts in _LOCATIONS.items():
        envelope = json.dumps({
            "version": "0", "id": "0d7c5a3e-9b21-4f6a-8e44-2c1b7f9a6d30",
            "detail-type": "site-report", "source": source, "account": ctx.account,
            "time": "2025-03-14T09:26:53Z", "region": ctx.region, "resources": [],
            "detail": {"mark": "probe", "location": location},
        })
        for label, want in zip(patterns, verdicts):
            got = events.test_event_pattern(EventPattern=patterns[label], Event=envelope)["Result"]
            if got is not want:
                wrong.append((label, location, got))
    assert wrong == [], f"(pattern, location, verdict) that ignore the last occurrence: {wrong!r}"

    bus = ctx.unique_name("sim2real-dupkey-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus),
                             "ResourceNotFoundException"))
    queues = {}
    for label, pattern in [*patterns.items(), ("every", json.dumps({"source": [source]}))]:
        url, arn = _sink(ctx, sqs, label)
        _route(ctx, events, sqs, bus, label, pattern, url, arn)
        queues[label] = url

    # A new rule can miss the first events after its creation: prime until every rule delivers.
    primed: dict[str, set] = {label: set() for label in queues}
    for attempt in range(6):
        mark = f"primer-{attempt}"
        _send(events, bus, source, {mark: _PRIMER})
        for _ in range(4):
            for label, url in queues.items():
                primed[label] |= _drain(sqs, url)
            if all(primed.values()):
                break
        if all(primed.values()):
            break
    assert all(primed.values()), f"rules that never delivered a primer event: {primed!r}"

    marks = {ctx.unique_name(f"{loc}-"): loc for loc in _LOCATIONS}
    _send(events, bus, source, marks)
    seen: dict[str, set] = {label: set() for label in queues}
    began = time.monotonic()
    while not set(marks) <= seen["every"]:
        assert time.monotonic() - began < 120, (
            f"the source-only rule delivered {sorted(seen['every'])!r} of {sorted(marks)!r}"
        )
        for label, url in queues.items():
            seen[label] |= _drain(sqs, url)
    # Keep reading for three times the control's delivery time, so a late wrong match shows.
    hold = time.monotonic() + max(10.0, 3.0 * (time.monotonic() - began))
    while time.monotonic() < hold:
        for label, url in queues.items():
            seen[label] |= _drain(sqs, url)

    for index, label in enumerate(patterns):
        want = {m for m, loc in marks.items() if _LOCATIONS[loc][index]}
        got = seen[label] & set(marks)
        assert got == want, (
            f"the {label} rule delivered {sorted(marks[m] for m in got)!r}, "
            f"expected {sorted(marks[m] for m in want)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
