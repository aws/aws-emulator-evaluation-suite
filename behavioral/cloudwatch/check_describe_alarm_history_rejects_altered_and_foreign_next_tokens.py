"""describe-alarm-history-rejects-altered-and-foreign-next-tokens."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-alarm-history-rejects-altered-and-foreign-next-tokens"
GROUP = "pagination"
SERVICES = ["cloudwatch"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the NextToken to be refused, but the call succeeded: {answer!r}")


def _altered(token: str) -> str:
    """The token with its middle character replaced by a different one."""
    i = len(token) // 2
    swap = "Q" if token[i] != "Q" else "R"
    return token[:i] + swap + token[i + 1:]


def _poll(read, done, what, budget_s=120):
    """Return ``read()`` once ``done`` holds on it; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not observed within {budget_s}s; last answer {answer!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeAlarmHistory refuses a NextToken it never issued (one it issued with a character
    altered, or one GetMetricData issued) with InvalidNextToken naming the token, while the
    token it issued pages through every state change once.
    """
    cw = ctx.client("cloudwatch")
    namespace = ctx.unique_name()
    alarm = ctx.unique_name()

    cw.put_metric_alarm(
        AlarmName=alarm,
        Namespace=namespace,
        MetricName="Backlog",
        Statistic="Maximum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=10.0,
        ComparisonOperator="GreaterThanThreshold",
        # The watched metric never receives data, so only the check's own state changes occur.
        TreatMissingData="ignore",
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))

    reasons = ["raised by check step 1", "cleared by check step 2", "raised by check step 3"]
    for state, reason in zip(("ALARM", "OK", "ALARM"), reasons):
        cw.set_alarm_state(AlarmName=alarm, StateValue=state, StateReason=reason)

    def page(**extra):
        return cw.describe_alarm_history(
            AlarmName=alarm, HistoryItemType="StateUpdate", MaxRecords=1, **extra
        )

    def all_items():
        found = []
        for p in cw.get_paginator("describe_alarm_history").paginate(
            AlarmName=alarm, HistoryItemType="StateUpdate"
        ):
            found.extend(p["AlarmHistoryItems"])
        return found

    _poll(all_items, lambda items: len(items) == 3, "three StateUpdate history items")
    first = page()
    token = first.get("NextToken")
    assert isinstance(token, str) and token and token.strip() == token, (
        f"a one-record page of three history items returned no usable NextToken "
        f"(type {type(token).__name__})"
    )

    # A NextToken GetMetricData issued, from data the check wrote.
    minute = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    cw.put_metric_data(
        Namespace=namespace,
        MetricData=[
            {"MetricName": "Probe", "Timestamp": minute - timedelta(minutes=k), "Value": float(k)}
            for k in range(1, 4)
        ],
    )
    metric_page = _poll(
        lambda: cw.get_metric_data(
            MetricDataQueries=[{
                "Id": "probe",
                "MetricStat": {
                    "Metric": {"Namespace": namespace, "MetricName": "Probe"},
                    "Period": 60,
                    "Stat": "Maximum",
                },
            }],
            StartTime=minute - timedelta(minutes=5),
            EndTime=minute + timedelta(minutes=1),
            MaxDatapoints=1,
        ),
        lambda r: bool(r.get("NextToken")),
        "a GetMetricData page with a NextToken",
    )
    foreign = metric_page["NextToken"]
    assert isinstance(foreign, str) and foreign and foreign != token, (
        f"GetMetricData returned no usable NextToken distinct from the history token "
        f"(type {type(foreign).__name__})"
    )

    for variant, bad in (("an altered history token", _altered(token)), ("a GetMetricData token", foreign)):
        code, message = _refusal(lambda b=bad: page(NextToken=b))
        # The message names the refused token; it is masked so the template is graded.
        masked = message.replace(bad, "<token>")
        assert (code, masked) == ("InvalidNextToken", "Invalid NextToken : <token>"), (
            f"DescribeAlarmHistory with {variant} answered code {code!r} and message {masked!r} "
            f"(token masked), expected InvalidNextToken 'Invalid NextToken : <token>'"
        )

    # Positive control after the refusals: the issued token walks the remaining items exactly once.
    seen = [(i["Timestamp"], i["HistorySummary"]) for i in first["AlarmHistoryItems"]]
    next_token = token
    for _ in range(5):
        if not next_token:
            break
        nxt = page(NextToken=next_token)
        seen.extend((i["Timestamp"], i["HistorySummary"]) for i in nxt["AlarmHistoryItems"])
        next_token = nxt.get("NextToken")
    assert not next_token, f"the issued token was still paging after 5 pages; seen {seen!r}"
    expected = sorted(
        (i["Timestamp"], i["HistorySummary"]) for i in all_items()
    )
    assert sorted(seen) == expected and len(set(seen)) == 3, (
        f"paging one record at a time returned {seen!r}, expected each of {expected!r} once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
