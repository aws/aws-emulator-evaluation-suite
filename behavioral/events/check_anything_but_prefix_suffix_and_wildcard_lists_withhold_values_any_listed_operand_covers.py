"""anything-but-prefix-suffix-and-wildcard-lists-withhold-values-any-listed-operand-covers."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-prefix-suffix-and-wildcard-lists-withhold-values-any-listed-operand-covers"
GROUP = "event-pattern"
SERVICES = ["events"]

_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

# Each field carries the list form of one nested anything-but operator; the fields are ANDed.
_FILTERS = {
    "state": [{"anything-but": {"prefix": ["init", "stop"]}}],
    "file": [{"anything-but": {"suffix": [".txt", ".rtf"]}}],
    "path": [{"anything-but": {"wildcard": ["*/lib/*", "*/bin/*"]}}],
}

# The legal neighbour escapes every listed operand of every field.
_BASE = {"state": "running", "file": "report.pdf", "path": "/usr/share/doc"}

# label -> (fields replaced in the base detail, does the pattern match)
_CASES = {
    "escapes-every-operand": ({}, True),
    "state-has-first-prefix": ({"state": "initializing"}, False),
    "state-has-second-prefix": ({"state": "stopped"}, False),
    "state-prefix-only-inside": ({"state": "reinit"}, True),
    "file-has-first-suffix": ({"file": "notes.txt"}, False),
    "file-has-second-suffix": ({"file": "letter.rtf"}, False),
    "file-suffix-only-inside": ({"file": "notes.txt.gz"}, True),
    "path-has-first-glob": ({"path": "/opt/lib/x"}, False),
    "path-has-second-glob": ({"path": "/usr/bin/tool"}, False),
}


def _undo(call, *gone: str):
    """A cleanup that runs ``call`` and treats only the listed codes as already deleted."""

    def run_it() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _event_json(ctx, source: str, detail: dict) -> str:
    """A complete event envelope, with every field TestEventPattern requires."""
    return json.dumps({
        "id": "0f6c1d2e-3a4b-4c5d-8e9f-a0b1c2d3e4f5", "version": "0", "source": source,
        "detail-type": "sim2real-anything-but-lists", "account": ctx.account,
        "region": ctx.region, "time": "2026-01-02T03:04:05Z", "resources": [], "detail": detail,
    })


def _sink(ctx, sqs, label: str):
    """A queue that keeps a read message hidden, so each delivery is read once."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-ablist-{label}-"),
        Attributes={"VisibilityTimeout": "600"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url), *_GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _route(ctx, events, sqs, bus: str, pattern: dict, url: str, queue_arn: str, label: str) -> None:
    """A rule on ``bus`` with ``pattern`` delivering to the queue, which admits only that rule."""
    name = ctx.unique_name(f"sim2real-ablist-{label}-")
    rule_arn = events.put_rule(
        Name=name, EventBusName=bus, EventPattern=json.dumps(pattern), State="ENABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["RuleArn"]
    ctx.on_cleanup(_undo(lambda: events.delete_rule(Name=name, EventBusName=bus),
                         "ResourceNotFoundException"))
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": rule_arn}},
        }],
    })})
    added = events.put_targets(Rule=name, EventBusName=bus,
                               Targets=[{"Id": "sink", "Arn": queue_arn}])
    assert added["FailedEntryCount"] == 0, f"PutTargets refused the queue: {added['FailedEntries']!r}"
    ctx.on_cleanup(_undo(lambda: events.remove_targets(Rule=name, EventBusName=bus, Ids=["sink"]),
                         "ResourceNotFoundException"))


def _probes(sqs, url: str) -> set:
    """The probe markers of the events one short poll of ``url`` returns."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    return {json.loads(m["Body"])["detail"]["probe"] for m in got.get("Messages", [])}


def _send(events, bus: str, source: str, details: list) -> None:
    sent = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "sim2real-anything-but-lists",
         "Detail": json.dumps(d)} for d in details
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused an entry: {sent['Entries']!r}"


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """anything-but with a list of prefixes, suffixes or wildcards withholds a value any one listed
    operand covers, in TestEventPattern and on a live rule, and passes a value that escapes all.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.ablist.")
    pattern = {"source": [source], "detail": _FILTERS}

    for label, (change, want) in _CASES.items():
        verdict = events.test_event_pattern(
            EventPattern=json.dumps(pattern), Event=_event_json(ctx, source, {**_BASE, **change}),
        )["Result"]
        assert verdict is want, (
            f"TestEventPattern for {label} ({change!r}): expected {want}, got {verdict!r}"
        )

    bus = ctx.unique_name("sim2real-ablist-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    kept_url, kept_arn = _sink(ctx, sqs, "kept")
    all_url, all_arn = _sink(ctx, sqs, "all")
    _route(ctx, events, sqs, bus, pattern, kept_url, kept_arn, "filtered")
    _route(ctx, events, sqs, bus, {"source": [source]}, all_url, all_arn, "catchall")

    # A new rule may take a moment to take effect: resend the matching base event until both
    # rules have delivered one, so every later event meets two live rules.
    ready_kept: set = set()
    ready_all: set = set()
    for attempt in range(10):
        _send(events, bus, source, [{**_BASE, "probe": f"ready-{attempt}"}])
        for _ in range(3):
            ready_kept |= _probes(sqs, kept_url)
            ready_all |= _probes(sqs, all_url)
            if ready_kept and ready_all:
                break
        if ready_kept and ready_all:
            break
    assert ready_kept and ready_all, (
        f"the matching base event never reached both rules: filtered {sorted(ready_kept)!r}, "
        f"catch-all {sorted(ready_all)!r}"
    )

    markers = {label: ctx.unique_name(f"{label}-") for label in _CASES}
    _send(events, bus, source,
          [{**_BASE, **change, "probe": markers[label]} for label, (change, _) in _CASES.items()])
    everything = set(markers.values())
    expected = {markers[label] for label, (_, want) in _CASES.items() if want}

    kept: set = set()
    seen: set = set()
    start = time.monotonic()
    latency = None  # time until the first of the batch's events arrived: one event's latency
    while not (everything <= seen and expected <= kept):
        assert time.monotonic() - start < 120, (
            f"in 120 s the catch-all rule delivered {len(seen & everything)} of {len(everything)} "
            f"events and the filtered rule {len(kept & expected)} of {len(expected)}"
        )
        kept |= _probes(sqs, kept_url)
        seen |= _probes(sqs, all_url)
        if latency is None and (seen | kept) & everything:
            latency = time.monotonic() - start
    if latency is None:
        latency = time.monotonic() - start
    # Keep reading for three times one event's delivery latency (bounded) so a late wrong
    # delivery is caught.
    hold_until = time.monotonic() + min(60.0, max(10.0, 3.0 * latency))
    while time.monotonic() < hold_until:
        kept |= _probes(sqs, kept_url)
        seen |= _probes(sqs, all_url)

    by_marker = {m: label for label, m in markers.items()}
    kept_cases = sorted(by_marker[m] for m in kept if m in by_marker)
    assert kept & everything == expected, (
        f"the filtered rule delivered {kept_cases!r}; expected only "
        f"{sorted(label for label, (_, want) in _CASES.items() if want)!r}"
    )
    assert seen & everything == everything, (
        f"the catch-all rule delivered {sorted(by_marker[m] for m in seen if m in by_marker)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
