"""wildcard-literals-between-stars-must-not-overlap-to-match."""
from __future__ import annotations

import fnmatch
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wildcard-literals-between-stars-must-not-overlap-to-match"
GROUP = "event-pattern"
SERVICES = ["events"]

_GONE_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")

# A glob whose one literal repeats after a star, so overlapping occurrences can mislead a matcher.
_GLOB = "*aba*aba"

# label -> value of detail.tag. None holds a glob metacharacter other than the star, so a
# case-sensitive whole-string glob (fnmatchcase) computes each verdict.
_VALUES = {
    "two-adjacent-copies": "abaaba",
    "copies-share-a-letter": "ababa",
    "three-overlapping-copies": "abababa",
    "copies-with-text-between": "xabazaba",
    "one-copy-only": "aba",
    "text-after-the-last-copy": "abaabax",
    "other-case": "ABAABA",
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
        "id": "5b1e7c40-2d9a-4f3b-9c6e-1a2b3c4d5e6f", "version": "0", "source": source,
        "detail-type": "sim2real-wildcard-overlap", "account": ctx.account,
        "region": ctx.region, "time": "2026-01-02T03:04:05Z", "resources": [], "detail": detail,
    })


def _sink(ctx, sqs, label: str):
    """A queue that keeps a read message hidden, so each delivery is read once."""
    url = sqs.create_queue(
        QueueName=ctx.unique_name(f"sim2real-wcover-{label}-"),
        Attributes={"VisibilityTimeout": "600"}, tags={"sim2real": CHECK},
    )["QueueUrl"]
    ctx.on_cleanup(_undo(lambda: sqs.delete_queue(QueueUrl=url), *_GONE_QUEUE))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _route(ctx, events, sqs, bus: str, pattern: dict, url: str, queue_arn: str, label: str) -> None:
    """A rule on ``bus`` with ``pattern`` delivering to the queue, which admits only that rule."""
    name = ctx.unique_name(f"sim2real-wcover-{label}-")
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
        {"EventBusName": bus, "Source": source, "DetailType": "sim2real-wildcard-overlap",
         "Detail": json.dumps(d)} for d in details
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused an entry: {sent['Entries']!r}"


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A wildcard whose literal repeats after a star matches only when the copies fit without
    sharing characters: TestEventPattern and a live rule withhold an overlapping value.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.wcover.")
    pattern = {"source": [source], "detail": {"tag": [{"wildcard": _GLOB}]}}
    wants = {label: fnmatch.fnmatchcase(value, _GLOB) for label, value in _VALUES.items()}

    for label, value in _VALUES.items():
        verdict = events.test_event_pattern(
            EventPattern=json.dumps(pattern), Event=_event_json(ctx, source, {"tag": value}),
        )["Result"]
        assert verdict is wants[label], (
            f"TestEventPattern for {label} ({value!r} against {_GLOB!r}): expected "
            f"{wants[label]}, got {verdict!r}"
        )

    bus = ctx.unique_name("sim2real-wcover-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    kept_url, kept_arn = _sink(ctx, sqs, "kept")
    all_url, all_arn = _sink(ctx, sqs, "all")
    _route(ctx, events, sqs, bus, pattern, kept_url, kept_arn, "filtered")
    _route(ctx, events, sqs, bus, {"source": [source]}, all_url, all_arn, "catchall")

    # A new rule may take a moment to take effect: resend a matching event until both rules
    # have delivered one, so every later event meets two live rules.
    ready_kept: set = set()
    ready_all: set = set()
    for attempt in range(10):
        _send(events, bus, source, [{"tag": _VALUES["two-adjacent-copies"], "probe": f"ready-{attempt}"}])
        for _ in range(3):
            ready_kept |= _probes(sqs, kept_url)
            ready_all |= _probes(sqs, all_url)
            if ready_kept and ready_all:
                break
        if ready_kept and ready_all:
            break
    assert ready_kept and ready_all, (
        f"the matching event never reached both rules: filtered {sorted(ready_kept)!r}, "
        f"catch-all {sorted(ready_all)!r}"
    )

    markers = {label: ctx.unique_name(f"{label}-") for label in _VALUES}
    _send(events, bus, source,
          [{"tag": value, "probe": markers[label]} for label, value in _VALUES.items()])
    everything = set(markers.values())
    expected = {markers[label] for label, want in wants.items() if want}

    kept: set = set()
    seen: set = set()
    start = time.monotonic()
    while not (everything <= seen and expected <= kept):
        assert time.monotonic() - start < 120, (
            f"in 120 s the catch-all rule delivered {len(seen & everything)} of {len(everything)} "
            f"events and the filtered rule {len(kept & expected)} of {len(expected)}"
        )
        kept |= _probes(sqs, kept_url)
        seen |= _probes(sqs, all_url)
    # Keep reading for three times the delivery latency so a late wrong delivery is caught.
    hold_until = time.monotonic() + max(10.0, 3.0 * (time.monotonic() - start))
    while time.monotonic() < hold_until:
        kept |= _probes(sqs, kept_url)
        seen |= _probes(sqs, all_url)

    by_marker = {m: label for label, m in markers.items()}
    assert kept & everything == expected, (
        f"the wildcard rule delivered {sorted(by_marker[m] for m in kept if m in by_marker)!r}; "
        f"expected only {sorted(label for label, want in wants.items() if want)!r}"
    )
    assert seen & everything == everything, (
        f"the catch-all rule delivered {sorted(by_marker[m] for m in seen if m in by_marker)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
