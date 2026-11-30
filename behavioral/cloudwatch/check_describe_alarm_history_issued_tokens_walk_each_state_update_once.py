"""describe-alarm-history-issued-tokens-walk-each-state-update-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-alarm-history-issued-tokens-walk-each-state-update-once"
GROUP = "pagination"
SERVICES = ["cloudwatch"]

_STATES = ["ALARM", "OK", "ALARM", "OK", "ALARM"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, what, cap_s=90.0):
    """Read until ``done(value)``; raise naming the last value when the bounded wait ends."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(1.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(1.0)


def _reason(item):
    return json.loads(item["HistoryData"])["newState"]["stateReason"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following the NextToken DescribeAlarmHistory issues with MaxRecords=2 returns every
    StateUpdate of the alarm exactly once, oldest first, and the last page carries no token.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DescribeAlarmHistory.html
    """
    cw = ctx.client("cloudwatch")
    alarm = ctx.unique_name("sim2real-cw-histpage-")
    cw.put_metric_alarm(
        AlarmName=alarm,
        Namespace=ctx.unique_name("sim2real-cw-histpage-ns-"),
        MetricName="Hits",
        Statistic="Sum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="GreaterThanThreshold",
        TreatMissingData="ignore",
        ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    reasons = []
    for step, state in enumerate(_STATES, start=1):
        reason = f"driven transition {step} to {state}"
        cw.set_alarm_state(AlarmName=alarm, StateValue=state, StateReason=reason)
        reasons.append(reason)
        _wait_for(
            ctx,
            lambda: cw.describe_alarms(AlarmNames=[alarm])["MetricAlarms"][0]["StateReason"],
            lambda got, want=reason: got == want,
            f"alarm reporting reason {reason!r}",
        )

    query = {"AlarmName": alarm, "HistoryItemType": "StateUpdate", "ScanBy": "TimestampAscending"}
    full = _wait_for(
        ctx,
        lambda: cw.describe_alarm_history(**query, MaxRecords=100),
        lambda resp: len(resp["AlarmHistoryItems"]) >= len(reasons),
        f"{len(reasons)} StateUpdate items in the alarm history",
    )
    assert "NextToken" not in full, f"a 100-record read of 5 items still returned a NextToken: {full!r}"
    full_reasons = [_reason(i) for i in full["AlarmHistoryItems"]]
    assert full_reasons == reasons, f"oldest-first history reasons were {full_reasons!r}, expected {reasons!r}"

    pages = []
    kwargs = {**query, "MaxRecords": 2}
    while True:
        resp = cw.describe_alarm_history(**kwargs)
        pages.append(resp)
        if "NextToken" not in resp:
            break
        assert len(pages) < 10, f"paging 5 items by 2 still had a NextToken after {len(pages)} pages"
        kwargs["NextToken"] = resp["NextToken"]

    sizes = [len(p["AlarmHistoryItems"]) for p in pages]
    assert sizes == [2, 2, 1], f"MaxRecords=2 over 5 items gave page sizes {sizes!r}, expected [2, 2, 1]"
    walked = [_reason(i) for p in pages for i in p["AlarmHistoryItems"]]
    assert walked == reasons, f"the token walk returned reasons {walked!r}, expected {reasons!r} once each"
    walked_items = [i for p in pages for i in p["AlarmHistoryItems"]]
    assert walked_items == full["AlarmHistoryItems"], (
        "the paged items differ from the single-page read: "
        f"paged {walked_items!r}, single {full['AlarmHistoryItems']!r}"
    )

    replay = cw.describe_alarm_history(**query, MaxRecords=2, NextToken=pages[0]["NextToken"])
    replayed = [_reason(i) for i in replay["AlarmHistoryItems"]]
    assert replayed == reasons[2:4], f"re-sending the first page's token returned {replayed!r}, expected {reasons[2:4]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
