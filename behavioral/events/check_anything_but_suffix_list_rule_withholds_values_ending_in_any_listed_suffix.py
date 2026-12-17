"""anything-but-suffix-list-rule-withholds-values-ending-in-any-listed-suffix."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-suffix-list-rule-withholds-values-ending-in-any-listed-suffix"
GROUP = "event-pattern-delivery"
SERVICES = ["events"]

SUFFIXES = [".tmp", ".bak"]

# (case, raw JSON for detail.file or None to omit the field, delivered through the suffix rule?)
FILES = [
    ("ends-in-first-suffix", '"draft.tmp"', False),
    ("ends-in-second-suffix", '"ledger.bak"', False),
    ("value-is-exactly-a-suffix", '".tmp"', False),
    ("suffix-in-other-case", '"draft.TMP"', True),
    ("suffix-not-at-the-end", '"draft.tmp.gz"', True),
    ("unlisted-extension", '"report.csv"', True),
    ("number", "404", True),
    ("null", "null", True),
    ("array-every-element-excluded", '["a.tmp", "b.bak"]', False),
    ("array-one-element-escapes", '["a.tmp", "b.csv"]', True),
    ("file-absent", None, False),
]

_QUEUE_MISSING = ("AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _detail(case: str, file_json: str | None) -> str:
    """The detail object as JSON text, with ``file_json`` written verbatim."""
    if file_json is None:
        return json.dumps({"case": case})
    return '{"case": ' + json.dumps(case) + ', "file": ' + file_json + "}"


def _target_queue(ctx, events, sqs, bus: str, role: str, pattern: dict) -> str:
    """Own queue fed by its own rule on ``bus``; returns the queue URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-absuf-{role}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), *_QUEUE_MISSING))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    rule = ctx.unique_name(f"sim2real-absuf-{role}-")
    rarn = events.put_rule(Name=rule, EventBusName=bus, EventPattern=json.dumps(pattern),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["RuleArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus),
                             "ResourceNotFoundException"))
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": qarn,
        "Condition": {"ArnEquals": {"aws:SourceArn": rarn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    put = events.put_targets(Rule=rule, EventBusName=bus, Targets=[{"Id": role, "Arn": qarn}])
    assert put["FailedEntryCount"] == 0, f"PutTargets for {role} failed: {put['FailedEntries']!r}"
    ctx.on_cleanup(_teardown(lambda: events.remove_targets(Rule=rule, EventBusName=bus, Ids=[role]),
                             "ResourceNotFoundException"))
    return url


def _read(sqs, url: str, into: set) -> None:
    """Add the ``detail.case`` of each event one receive returns, deleting each message."""
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        into.add(json.loads(msg["Body"])["detail"]["case"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A rule with `anything-but` over a `suffix` list withholds each string ending, case-sensitively,
    in a listed suffix, an array of only such strings and an absent field, and delivers every other event.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    sqs = ctx.client("sqs")
    source = ctx.unique_name("sim2real.absuf.")
    bus = ctx.unique_name("sim2real-absuf-bus-")
    events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    kept_url = _target_queue(ctx, events, sqs, bus, "kept", {
        "source": [source], "detail": {"file": [{"anything-but": {"suffix": SUFFIXES}}]}})
    # A source-only rule sees every event: it proves each was published and times the watch.
    all_url = _target_queue(ctx, events, sqs, bus, "all", {"source": [source]})

    entries = [
        {"EventBusName": bus, "Source": source, "DetailType": "FileStored", "Detail": _detail(c, v)}
        for c, v, _ in FILES
    ]
    began = time.monotonic()
    for first in range(0, len(entries), 10):  # PutEvents takes at most 10 entries per request
        out = events.put_events(Entries=entries[first:first + 10])
        assert out["FailedEntryCount"] == 0, f"PutEvents rejected an entry: {out['Entries']!r}"

    published = {c for c, _, _ in FILES}
    expected = {c for c, _, delivered in FILES if delivered}
    kept: set = set()
    seen_all: set = set()
    while not (seen_all >= published and kept >= expected):
        assert time.monotonic() - began < 180, (
            f"after 180 s the source-only rule delivered {sorted(seen_all)!r} of {sorted(published)!r} "
            f"and the suffix rule {sorted(kept)!r} of {sorted(expected)!r}"
        )
        _read(sqs, all_url, seen_all)
        _read(sqs, kept_url, kept)
    window = max(10.0, 3.0 * (time.monotonic() - began))

    # A withheld event that arrives late still shows up within three times the observed latency.
    until = time.monotonic() + window
    while time.monotonic() < until:
        _read(sqs, kept_url, kept)

    assert seen_all == published, f"the source-only rule delivered {sorted(seen_all)!r}"
    leaked = sorted(kept - expected)
    assert not leaked, (
        f"the anything-but suffix rule delivered withheld cases {leaked!r}; it delivered "
        f"{sorted(kept)!r}, expected {sorted(expected)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
