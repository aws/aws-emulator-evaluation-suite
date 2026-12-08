"""delete-alarms-mixing-log-and-metric-alarm-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-alarms-mixing-log-and-metric-alarm-rejected"
GROUP = "rejection"
SERVICES = ["cloudwatch"]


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


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises as ``(code, message)``; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused, got {out!r}")


def _alarm_names(cw, names: list[str], kind: str) -> list[str]:
    """Names DescribeAlarms lists for ``names`` under one alarm type."""
    key = {"MetricAlarm": "MetricAlarms", "LogAlarm": "LogAlarms"}[kind]
    pages = cw.get_paginator("describe_alarms").paginate(AlarmNames=names, AlarmTypes=[kind])
    return sorted(a["AlarmName"] for page in pages for a in page[key])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteAlarms that names a log alarm together with a metric alarm is refused and deletes neither;
    sent one alarm at a time, the same deletes succeed and each list goes empty.
    """
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    group = ctx.unique_name("/sim2real-behav-mixdel/")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    described = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group]
    assert len(described) == 1, f"expected the new log group listed once, got {len(described)}"
    group_arn = described[0]["logGroupArn"]

    role = ctx.unique_name("sim2real-behav-mixdel-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"}, "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(role), role_arn), (
        f"CreateRole gave a role ARN of unexpected shape: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role,
        PolicyName="alarm-query",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["logs:StartQuery", "logs:StopQuery", "logs:GetQueryResults", "logs:DescribeLogGroups"],
                "Resource": [group_arn, f"{group_arn}:*"],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="alarm-query"), "NoSuchEntity"))

    log_alarm = ctx.unique_name("sim2real-behav-mixdel-log-")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[log_alarm]), "ResourceNotFound"))
    for attempt in range(6):
        try:
            cw.put_log_alarm(
                AlarmName=log_alarm,
                ScheduledQueryConfiguration={
                    "QueryString": "fields @message | filter @message like /DENY/",
                    "LogGroupIdentifiers": [group],
                    "ScheduledQueryRoleARN": role_arn,
                    "AggregationExpression": "count(*)",
                    "ScheduleConfiguration": {"ScheduleExpression": "rate(30 minutes)", "StartTimeOffset": 1800},
                },
                QueryResultsToEvaluate=1,
                QueryResultsToAlarm=1,
                Threshold=3.0,
                ComparisonOperator="GreaterThanOrEqualToThreshold",
                ActionsEnabled=False,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            break
        except ClientError as exc:
            # The role can be refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "ValidationError" or attempt == 5:
                raise
            time.sleep(2 * 2**attempt)

    metric_alarm = ctx.unique_name("sim2real-behav-mixdel-metric-")
    cw.put_metric_alarm(
        AlarmName=metric_alarm,
        Namespace="Sim2Real/MixedDelete",
        MetricName="Requests",
        Statistic="Sum",
        Period=300,
        EvaluationPeriods=1,
        Threshold=10.0,
        ComparisonOperator="GreaterThanThreshold",
        ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[metric_alarm]), "ResourceNotFound"))

    assert _alarm_names(cw, [metric_alarm], "MetricAlarm") == [metric_alarm], "the metric alarm is not listed"
    assert _alarm_names(cw, [log_alarm], "LogAlarm") == [log_alarm], "the log alarm is not listed"

    got = _code_and_message(lambda: cw.delete_alarms(AlarmNames=[log_alarm, metric_alarm]))
    assert got == (
        "ValidationError",
        "Cannot delete log alarms together with metric or composite alarms in the same request",
    ), f"DeleteAlarms naming a log alarm and a metric alarm answered {got!r}"

    assert _alarm_names(cw, [metric_alarm], "MetricAlarm") == [metric_alarm], (
        "the refused mixed request deleted the metric alarm"
    )
    assert _alarm_names(cw, [log_alarm], "LogAlarm") == [log_alarm], "the refused mixed request deleted the log alarm"

    cw.delete_alarms(AlarmNames=[metric_alarm])
    assert _alarm_names(cw, [metric_alarm], "MetricAlarm") == [], "the metric alarm survived its own DeleteAlarms"
    assert _alarm_names(cw, [log_alarm], "LogAlarm") == [log_alarm], "deleting the metric alarm removed the log alarm"
    cw.delete_alarms(AlarmNames=[log_alarm])
    assert _alarm_names(cw, [log_alarm], "LogAlarm") == [], "the log alarm survived its own DeleteAlarms"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
