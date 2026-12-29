"""eventbridge-matched-events-non-minute-period-beyond-three-hours-rejected."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eventbridge-matched-events-non-minute-period-beyond-three-hours-rejected"
GROUP = "metric-retrieval"
SERVICES = ["cloudwatch", "events"]

#: Events this check publishes to its own bus; its rule matches every one of them.
_SENT = 3
#: A StartTime this far back is past the three-hour boundary the Period rules are stated for.
_BEYOND = timedelta(hours=4)
#: A StartTime inside the three-hour boundary, for the same reads.
_INSIDE = timedelta(hours=1)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:metrics",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """With a StartTime four hours back, GetMetricStatistics on a rule's AWS/Events MatchedEvents
    series refuses Period=90 with the same InvalidParameterValue a one-hour window gets, serves
    the event total at Period=60 and 120, and returns the one-hour window's total at Period=30.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_GetMetricStatistics.html
    Reference: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-monitoring.html
    """
    events = ctx.client("events")
    cw = ctx.client("cloudwatch")
    owner_tag = [{"Key": "sim2real", "Value": "cloudwatch__events"}]

    bus = ctx.unique_name("sim2real-xsvc-gms-bus-")
    bus_arn = events.create_event_bus(Name=bus, Tags=owner_tag)["EventBusArn"]
    ctx.on_cleanup(_teardown(lambda: events.delete_event_bus(Name=bus), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:events:{re.escape(ctx.region)}:{ctx.account}:event-bus/{re.escape(bus)}", bus_arn
    ), f"CreateEventBus returned an ARN of an unexpected form: {bus_arn!r}"

    source = ctx.unique_name("sim2real.gms.")
    rule = ctx.unique_name("sim2real-xsvc-gms-rule-")
    events.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern=json.dumps({"source": [source]}),
        State="ENABLED",
        Tags=owner_tag,
    )
    ctx.on_cleanup(
        _teardown(lambda: events.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    put = events.put_events(
        Entries=[
            {
                "EventBusName": bus,
                "Source": source,
                "DetailType": "sim2real-gms-probe",
                "Detail": json.dumps({"seq": i}),
            }
            for i in range(_SENT)
        ]
    )
    assert put["FailedEntryCount"] == 0, f"PutEvents refused entries on the check's own bus: {put!r}"

    dims = [{"Name": "EventBusName", "Value": bus}, {"Name": "RuleName", "Value": rule}]

    def stats(back: timedelta, period: int) -> dict:
        now = datetime.now(timezone.utc)
        return cw.get_metric_statistics(
            Namespace="AWS/Events",
            MetricName="MatchedEvents",
            Dimensions=dims,
            StartTime=now - back,
            EndTime=now + timedelta(minutes=2),
            Period=period,
            Statistics=["Sum"],
        )

    def total(back: timedelta, period: int) -> float | None:
        points = stats(back, period)["Datapoints"]
        return float(sum(p["Sum"] for p in points)) if points else None

    # EventBridge publishes the rule's series about a minute after the match; wait for it to settle.
    settled = _settle(ctx, lambda: total(_INSIDE, 60), hold_s=60.0)
    assert settled == float(_SENT), (
        f"MatchedEvents Sum for the check's rule settled at {settled!r}, expected {float(_SENT)!r} "
        f"for {_SENT} matching entries"
    )

    # Positive control: the window beyond three hours at a whole-minute Period carries the same total.
    for period in (60, 120):
        got = total(_BEYOND, period)
        assert got == float(_SENT), (
            f"StartTime {_BEYOND} back, Period={period}: MatchedEvents Sum {got!r}, expected "
            f"{float(_SENT)!r}"
        )

    # The one break: a Period that is not a multiple of 60 on the same window is refused.
    code, message = _error(lambda: stats(_BEYOND, 90))
    assert (code, message) == ("InvalidParameterValue", "The parameter Period must be a multiple of 60."), (
        f"StartTime {_BEYOND} back, Period=90: expected InvalidParameterValue with the multiple-of-60 "
        f"message, got {(code, message)!r}"
    )

    # The one-hour window refuses the same Period with the same code and message.
    inside_90 = _error(lambda: stats(_INSIDE, 90))
    assert inside_90 == (code, message), (
        f"StartTime {_INSIDE} back, Period=90: expected the same refusal as {_BEYOND} back "
        f"{(code, message)!r}, got {inside_90!r}"
    )

    # Restore: the identical request at the neighbouring whole-minute Period is served again.
    again = total(_BEYOND, 120)
    assert again == float(_SENT), (
        f"after the refusal, Period=120 on the same window read {again!r}, expected {float(_SENT)!r}"
    )

    # A sub-minute Period with a StartTime past three hours still returns this minute's data,
    # the same total the one-hour window returns at that Period.
    inside_30 = total(_INSIDE, 30)
    beyond_30 = total(_BEYOND, 30)
    assert inside_30 == float(_SENT), (
        f"StartTime {_INSIDE} back, Period=30: MatchedEvents Sum {inside_30!r}, expected "
        f"{float(_SENT)!r}"
    )
    assert beyond_30 == inside_30, (
        f"StartTime {_BEYOND} back, Period=30: MatchedEvents Sum {beyond_30!r}, expected the "
        f"one-hour window's {inside_30!r}"
    )


def _settle(ctx, probe, *, hold_s: float):
    """probe()'s value once it is non-None and unchanged across reads hold_s apart; raises on timeout."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(600.0, left - 60.0))
    anchor, since, last = None, 0.0, None
    while time.monotonic() < deadline:
        last = probe()
        now = time.monotonic()
        if last is None or last != anchor:
            anchor, since = last, now
        elif now - since >= hold_s:
            return last
        time.sleep(2.0)
    raise AssertionError(f"MatchedEvents never held one value for {hold_s}s; last read {last!r}")


def _error(call) -> tuple[str, str]:
    """(code, message) of the ClientError call() raises; raises if the call succeeds."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
