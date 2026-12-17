"""wildcard-archive-keeps-events-whose-object-array-leaf-the-glob-spans."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wildcard-archive-keeps-events-whose-object-array-leaf-the-glob-spans"
GROUP = "event-pattern"
SERVICES = ["events"]

GLOB = "/srv/*/log"
# An archive's EventCount trails PutEvents by minutes.
_COUNT_BUDGET_S = 900

# detail.items value -> whether {"items": {"path": [{"wildcard": GLOB}]}} holds for it.
SAMPLES = {
    "second-object-fits": ([{"path": "/var/x/log"}, {"path": "/srv/a/log"}], True),
    "star-spans-a-slash": ([{"path": "/srv/a/b/log"}], True),
    "star-spans-nothing": ({"path": "/srv//log"}, True),
    "multibyte-segment": ([{"path": "/srv/\u65e5\u672c/log"}], True),
    "no-object-fits": ([{"path": "/var/x/log"}, {"path": "/srv/a/logs"}], False),
    "other-key-in-object": ([{"name": "/srv/a/log"}], False),
    "leaf-one-level-deeper": ([{"inner": {"path": "/srv/a/log"}}], False),
    "items-a-plain-string": ("/srv/a/log", False),
}


def _gone_ok(undo, *not_found: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _drop_archive(events, name: str) -> None:
    """Delete the archive and wait until it no longer describes, so its bus can go next."""
    try:
        events.delete_archive(ArchiveName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(60):
        try:
            events.describe_archive(ArchiveName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"archive {name} still described two minutes after DeleteArchive")


def _count_budget(ctx, reserve_s: float) -> float:
    """The count wait: the declared bound, cut to what the runner still allows."""
    left = ctx.time_left()
    return _COUNT_BUDGET_S if left is None else min(_COUNT_BUDGET_S, left - reserve_s)


def _envelope(ctx, source: str, sample: str) -> dict:
    return {
        "id": "00000000-0000-0000-0000-000000000002", "account": ctx.account, "source": source,
        "time": "2026-01-01T00:00:00Z", "region": ctx.region, "resources": [],
        "detail-type": "PathProbe", "detail": {"sample": sample, "items": SAMPLES[sample][0]},
    }


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A wildcard on a leaf under an array of objects archives an event when one object's leaf
    fits the glob, its star spanning slashes, nothing or multibyte text, and no other event.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    source = ctx.unique_name("sim2real.wcobj.")
    pattern = {"source": [source], "detail": {"items": {"path": [{"wildcard": GLOB}]}}}
    keep = sorted(s for s, (_, fits) in SAMPLES.items() if fits)

    verdicts = {
        s: events.test_event_pattern(EventPattern=json.dumps(pattern),
                                     Event=json.dumps(_envelope(ctx, source, s)))["Result"]
        for s in SAMPLES
    }
    matched = sorted(s for s, hit in verdicts.items() if hit)
    assert matched == keep, f"TestEventPattern matched {matched!r} for {GLOB!r}, expected {keep!r}"

    bus = ctx.unique_name("sim2real-wcobj-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_gone_ok(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    # Each sample gets an archive of its own: the glob pattern narrowed to that sample's name,
    # so the archive's count tells whether that event alone was kept.
    globbed = {}
    for s in SAMPLES:
        name = ctx.unique_name("sim2real-wcobj-g-")
        narrowed = {**pattern, "detail": {**pattern["detail"], "sample": [s]}}
        events.create_archive(ArchiveName=name, EventSourceArn=bus_arn, RetentionDays=1,
                              EventPattern=json.dumps(narrowed))
        ctx.on_cleanup(lambda n=name: _drop_archive(events, n))
        globbed[s] = name
    whole = ctx.unique_name("sim2real-wcobj-w-")
    events.create_archive(ArchiveName=whole, EventSourceArn=bus_arn, RetentionDays=1)
    ctx.on_cleanup(lambda: _drop_archive(events, whole))

    for name in (*globbed.values(), whole):
        _wait_for(lambda n=name: events.describe_archive(ArchiveName=n)["State"],
                  lambda s: s == "ENABLED", budget_s=180, what=f"archive {name} reaching ENABLED")

    sent = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "PathProbe",
         "Detail": json.dumps({"sample": s, "items": SAMPLES[s][0]})}
        for s in SAMPLES
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    # The archive without a pattern on the same bus is the twin that shows every event arrived.
    total = len(SAMPLES)
    seen = _wait_for(lambda: events.describe_archive(ArchiveName=whole)["EventCount"],
                     lambda n: n >= total, budget_s=_count_budget(ctx, 300),
                     what=f"the pattern-less archive counting {total} events")
    assert seen == total, f"the pattern-less archive counted {seen!r} events for {total} sent"

    def counts() -> dict:
        return {s: events.describe_archive(ArchiveName=n)["EventCount"] for s, n in globbed.items()}

    _wait_for(counts, lambda c: all(c[s] >= 1 for s in keep), budget_s=_count_budget(ctx, 270),
              what=f"the archives of {keep!r} each holding their event")
    expected = {s: int(s in keep) for s in SAMPLES}
    for _ in range(3):
        now = counts()
        held = sorted(s for s, c in now.items() if c)
        assert now == expected, (
            f"the archives held {held!r} (counts {now!r}); only {keep!r} carry an items[].path "
            f"that {GLOB!r} spans"
        )
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
