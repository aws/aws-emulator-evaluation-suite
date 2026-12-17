"""prefix-ignore-case-archive-withholds-values-that-only-resemble-the-operand."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "prefix-ignore-case-archive-withholds-values-that-only-resemble-the-operand"
GROUP = "event-pattern"
SERVICES = ["events"]

OPERAND = "EventB"
# An archive's EventCount trails PutEvents by minutes.
_COUNT_BUDGET_S = 900

# detail.svc value -> whether {"prefix": {"equals-ignore-case": "EventB"}} holds for it.
SAMPLES = {
    "lower": ("eventbridge", True),
    "upper": ("EVENTBRIDGE", True),
    "exact": ("EventB", True),
    "array-one-fits": (["xx", "eventbX"], True),
    "shorter-than-operand": ("Event", False),
    "operand-inside": ("my-eventbridge", False),
    "empty-string": ("", False),
    "number": (5, False),
    "null": (None, False),
    "array-none-fits": (["xx", "yy"], False),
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
        "id": "00000000-0000-0000-0000-000000000001", "account": ctx.account, "source": source,
        "time": "2026-01-01T00:00:00Z", "region": ctx.region, "resources": [],
        "detail-type": "SvcProbe", "detail": {"sample": sample, "svc": SAMPLES[sample][0]},
    }


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A prefix with equals-ignore-case keeps only values starting with the operand in any casing;
    a shorter value, an inner occurrence, an empty string, a number or null is never archived.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html
    """
    events = ctx.client("events")
    source = ctx.unique_name("sim2real.pic.")
    pattern = {"source": [source], "detail": {"svc": [{"prefix": {"equals-ignore-case": OPERAND}}]}}
    keep = sorted(s for s, (_, fits) in SAMPLES.items() if fits)

    verdicts = {
        s: events.test_event_pattern(EventPattern=json.dumps(pattern),
                                     Event=json.dumps(_envelope(ctx, source, s)))["Result"]
        for s in SAMPLES
    }
    assert sorted(s for s, hit in verdicts.items() if hit) == keep, (
        f"TestEventPattern matched {sorted(s for s, h in verdicts.items() if h)!r}, expected {keep!r}"
    )

    bus = ctx.unique_name("sim2real-pic-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])["EventBusArn"]
    ctx.on_cleanup(_gone_ok(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    # One archive per sample: the prefix pattern ANDed with that sample's own name, so each
    # archive's count says whether that one event was archived.
    by_sample = {}
    for s in SAMPLES:
        name = ctx.unique_name("sim2real-pic-f-")
        one = {**pattern, "detail": {**pattern["detail"], "sample": [s]}}
        events.create_archive(ArchiveName=name, EventSourceArn=bus_arn, RetentionDays=1,
                              EventPattern=json.dumps(one))
        ctx.on_cleanup(lambda n=name: _drop_archive(events, n))
        by_sample[s] = name
    everything = ctx.unique_name("sim2real-pic-a-")
    events.create_archive(ArchiveName=everything, EventSourceArn=bus_arn, RetentionDays=1)
    ctx.on_cleanup(lambda: _drop_archive(events, everything))

    for name in (*by_sample.values(), everything):
        state = _wait_for(lambda n=name: events.describe_archive(ArchiveName=n)["State"],
                          lambda s: s == "ENABLED", budget_s=180, what=f"archive {name} ENABLED")
        assert state == "ENABLED", f"archive {name} is {state!r}"

    sent = events.put_events(Entries=[
        {"EventBusName": bus, "Source": source, "DetailType": "SvcProbe",
         "Detail": json.dumps({"sample": s, "svc": SAMPLES[s][0]})}
        for s in SAMPLES
    ])
    assert sent["FailedEntryCount"] == 0, f"PutEvents refused entries: {sent['Entries']!r}"

    # The unfiltered archive on the same bus is the twin: once it holds every event, the
    # pipeline has seen all of them, and the per-sample counts are read against it.
    total = len(SAMPLES)
    every = _wait_for(lambda: events.describe_archive(ArchiveName=everything)["EventCount"],
                      lambda n: n >= total, budget_s=_count_budget(ctx, 300),
                      what=f"the unfiltered archive counting {total} events")
    assert every == total, f"the unfiltered archive counted {every!r} events for {total} sent"

    def held() -> dict:
        return {s: events.describe_archive(ArchiveName=n)["EventCount"] for s, n in by_sample.items()}

    want = {s: int(fits) for s, (_, fits) in SAMPLES.items()}
    _wait_for(held, lambda c: all(c[s] >= 1 for s in keep), budget_s=_count_budget(ctx, 270),
              what=f"the per-sample archives of {keep!r} each counting their event")
    for _ in range(3):
        counts = held()
        assert counts == want, (
            f"per-sample archive counts {counts!r}, expected {want!r}: only {keep!r} start with "
            f"{OPERAND!r} in some casing"
        )
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
