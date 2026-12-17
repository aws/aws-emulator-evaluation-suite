"""log-alarm-not-breaching-resolves-missing-results-to-ok-while-breaching-twin-alarms."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-alarm-not-breaching-resolves-missing-results-to-ok-while-breaching-twin-alarms"
GROUP = "log-alarms"
SERVICES = ["cloudwatch"]

# Lines are written, but no result carries the aggregated field, so every result is missing.
_QUERY = "fields @message"
_TAG = [{"Key": "sim2real", "Value": "log-alarm-tmd"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _query_role(ctx, group_arn: str) -> str:
    """A role CloudWatch Logs assumes to run the alarms' scheduled queries on one log group."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-latmd-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["logs:StartQuery", "logs:StopQuery", "logs:GetQueryResults"],
             "Resource": [group_arn, f"{group_arn}:*"]},
            {"Effect": "Allow", "Action": ["logs:DescribeLogGroups", "logs:GetQueryResults"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="query", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="query"), "NoSuchEntity"))
    return arn


def _states(cw, names: list[str]) -> dict[str, dict]:
    found = cw.describe_alarms(AlarmNames=names, AlarmTypes=["LogAlarm"])["LogAlarms"]
    return {a["AlarmName"]: a for a in found}


def _wait_left(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 20.0))


def _state_moves(cw, name: str) -> list[tuple[str, str]]:
    """(old, new) state pairs of the alarm's StateUpdate history, polled until one is recorded."""
    deadline = time.monotonic() + 60.0
    while True:
        items = cw.describe_alarm_history(
            AlarmName=name, AlarmTypes=["LogAlarm"], HistoryItemType="StateUpdate"
        )["AlarmHistoryItems"]
        if items or time.monotonic() > deadline:
            return [(json.loads(h["HistoryData"])["oldState"]["stateValue"],
                     json.loads(h["HistoryData"])["newState"]["stateValue"]) for h in items]
        time.sleep(2)


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-log.html
@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """A log alarm whose query yields no value treats it per TreatMissingData: notBreaching
    evaluates to OK while an identical breaching twin goes to ALARM, each recorded in its history.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-log.html
    """
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-latmd-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": "log-alarm-tmd"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="app")
    group_arn = next(
        g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    ).removesuffix(":*")
    role = _query_role(ctx, group_arn)

    now_ms = int(time.time() * 1000)
    put = logs.put_log_events(
        logGroupName=group, logStreamName="app",
        logEvents=[{"timestamp": now_ms + i, "message": f"request ok seq={i}"} for i in range(4)],
    )
    assert not put.get("rejectedLogEventsInfo"), f"log events rejected: {put['rejectedLogEventsInfo']!r}"

    calm = ctx.unique_name("sim2real-latmd-nb-")
    loud = ctx.unique_name("sim2real-latmd-br-")
    for name, treatment in ((calm, "notBreaching"), (loud, "breaching")):
        kwargs = dict(
            AlarmName=name,
            ScheduledQueryConfiguration={
                "QueryString": _QUERY,
                "LogGroupIdentifiers": [group],
                "ScheduledQueryRoleARN": role,
                "ScheduleConfiguration": {
                    "ScheduleExpression": "rate(1 minute)", "StartTimeOffset": 600, "EndTimeOffset": 0,
                },
                "AggregationExpression": "max(latency)",
            },
            QueryResultsToEvaluate=1,
            QueryResultsToAlarm=1,
            Threshold=5.0,
            ComparisonOperator="GreaterThanOrEqualToThreshold",
            TreatMissingData=treatment,
            Tags=_TAG,
        )
        # IAM propagation exposes no condition to poll: retry the first use of the new role, bounded.
        for attempt in range(8):
            try:
                cw.put_log_alarm(**kwargs)
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ValidationError" or attempt == 7:
                    raise
                time.sleep(2 ** min(attempt, 3))
        ctx.on_cleanup(_teardown(lambda n=name: cw.delete_alarms(AlarmNames=[n]), "ResourceNotFound"))

    stored = _states(cw, [calm, loud])
    assert {n: a.get("TreatMissingData") for n, a in stored.items()} == {
        calm: "notBreaching", loud: "breaching"
    }, f"TreatMissingData did not round-trip: {[(n, a.get('TreatMissingData')) for n, a in stored.items()]!r}"

    want = {calm: "OK", loud: "ALARM"}
    deadline = time.monotonic() + _wait_left(ctx, 420.0)
    while True:
        seen = _states(cw, [calm, loud])
        if all(seen.get(n, {}).get("StateValue") == s for n, s in want.items()):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                "missing query results did not resolve per treatment: "
                f"{[(n, a.get('StateValue'), a.get('StateReason')) for n, a in seen.items()]!r}"
            )
        time.sleep(10)

    for name, state in want.items():
        alarm = seen[name]
        assert "EvaluationState" not in alarm, (
            f"{state} must come from a clean evaluation, got EvaluationState={alarm.get('EvaluationState')!r}"
        )
        reason = json.loads(alarm["StateReasonData"])
        values = [r["value"] for r in reason.get("results", []) if "value" in r]
        assert values == [], f"a missing result must carry no value, {state} alarm read {reason!r}"
        moves = _state_moves(cw, name)
        assert moves == [("INSUFFICIENT_DATA", state)], f"{state} alarm history recorded {moves!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
