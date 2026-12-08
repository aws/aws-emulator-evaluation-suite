"""delete-alarms-naming-two-log-alarms-rejected-and-both-queries-survive."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-alarms-naming-two-log-alarms-rejected-and-both-queries-survive"
GROUP = "rejection"
SERVICES = ["cloudwatch", "logs"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _role_for_queries(ctx, group_arn: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-lad-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(role), created), (
        f"CreateRole answered an ARN of unexpected shape: {created!r}"
    )
    statement = {
        "Effect": "Allow",
        "Action": ["logs:StartQuery", "logs:StopQuery", "logs:GetQueryResults", "logs:DescribeLogGroups"],
        "Resource": [group_arn, f"{group_arn}:*"],
    }
    iam.put_role_policy(
        RoleName=role,
        PolicyName="query-one-group",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="query-one-group"), "NoSuchEntity")
    )
    return created


def _create_log_alarm(ctx, cw, group: str, role_arn: str) -> str:
    """A new log alarm over ``group``; its delete is registered before the create is attempted."""
    name = ctx.unique_name("sim2real-xsvc-lad-alarm-")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[name]), "ResourceNotFound"))
    for attempt in range(6):
        try:
            cw.put_log_alarm(
                AlarmName=name,
                ScheduledQueryConfiguration={
                    "QueryString": "fields @message | filter @message like /PANIC/",
                    "LogGroupIdentifiers": [group],
                    "ScheduledQueryRoleARN": role_arn,
                    "AggregationExpression": "count(*)",
                    "ScheduleConfiguration": {"ScheduleExpression": "rate(15 minutes)", "StartTimeOffset": 900},
                },
                QueryResultsToEvaluate=2,
                QueryResultsToAlarm=1,
                Threshold=0.0,
                ComparisonOperator="GreaterThanThreshold",
                ActionsEnabled=False,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return name
        except ClientError as exc:
            # A just-created role can be refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "ValidationError" or attempt == 5:
                raise
            time.sleep(2 * 2**attempt)
    raise AssertionError("unreachable")


def _query_arn(cw, alarm: str) -> str:
    found = cw.describe_alarms(AlarmNames=[alarm], AlarmTypes=["LogAlarm"])["LogAlarms"]
    assert len(found) == 1, f"DescribeAlarms(LogAlarm) listed {len(found)} alarms for one new log alarm"
    arn = found[0]["ScheduledQueryConfiguration"].get("QueryARN", "")
    assert re.fullmatch(r"arn:aws[a-z-]*:logs:[a-z0-9-]+:\d{12}:scheduled-query:[0-9a-f-]{36}", arn), (
        f"the log alarm's QueryARN has an unexpected shape: {arn!r}"
    )
    return arn


def _query_gone(logs, arn: str, ctx) -> tuple[str, str]:
    """The refusal GetScheduledQuery answers once the query is deleted, polled inside a bound."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, left - 30.0 if left is not None else 60.0)
    while True:
        try:
            logs.get_scheduled_query(identifier=arn)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "").replace(arn, "<query-arn>")
        if time.monotonic() > deadline:
            raise AssertionError("the deleted alarm's scheduled query is still readable after 60 s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAlarms naming two log alarms is refused whole: both alarms and both of their Logs
    scheduled queries remain, and each alarm deleted on its own takes its query with it.
    """
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real-xsvc-lad/")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    match = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group]
    assert len(match) == 1, f"DescribeLogGroups listed {len(match)} groups for the new name"
    role_arn = _role_for_queries(ctx, match[0]["logGroupArn"])

    first = _create_log_alarm(ctx, cw, group, role_arn)
    second = _create_log_alarm(ctx, cw, group, role_arn)
    queries = {first: _query_arn(cw, first), second: _query_arn(cw, second)}
    assert queries[first] != queries[second], "two log alarms reported the same scheduled query"
    states = {}
    for arn in queries.values():
        states[arn] = logs.get_scheduled_query(identifier=arn)["state"]
        assert states[arn] in ("ENABLED", "DISABLED"), f"a managed query reports state {states[arn]!r}"

    got = _refusal(lambda: cw.delete_alarms(AlarmNames=[first, second]))
    assert got == (
        "ValidationError",
        "Cannot delete [2] Log Alarms as only one log alarm delete is allowed in single request",
    ), f"DeleteAlarms naming two log alarms answered {got!r}"

    kept = cw.describe_alarms(AlarmNames=[first, second], AlarmTypes=["LogAlarm"])["LogAlarms"]
    assert sorted(a["AlarmName"] for a in kept) == sorted([first, second]), (
        f"the refused batch deleted alarms: {len(kept)} of 2 remain"
    )
    for arn in queries.values():
        held = logs.get_scheduled_query(identifier=arn)
        assert held["state"] == states[arn], (
            f"the refused batch moved a kept alarm's query from {states[arn]!r} to {held['state']!r}"
        )

    for alarm, arn in queries.items():
        cw.delete_alarms(AlarmNames=[alarm])
        left = cw.describe_alarms(AlarmNames=[alarm], AlarmTypes=["LogAlarm"])["LogAlarms"]
        assert left == [], f"a log alarm deleted on its own is still listed ({len(left)} entries)"
        refused = _query_gone(logs, arn, ctx)
        assert refused == ("ResourceNotFoundException", "Scheduled query with identifier <query-arn> not found"), (
            f"GetScheduledQuery for a deleted alarm's query answered {refused!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
