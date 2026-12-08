"""log-alarm-overwrite-and-delete-drive-its-managed-scheduled-query."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-alarm-overwrite-and-delete-drive-its-managed-scheduled-query"
GROUP = "lifecycle"
SERVICES = ["cloudwatch", "logs"]

_FIRST_QUERY = "fields @message | filter @message like /FAILED/"
_SECOND_QUERY = "fields @message | filter @message like /TIMEOUT/"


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


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _query_role(ctx, group_arn: str) -> str:
    """A role Logs assumes to run the alarm's query against the one log group."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-laq-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:StartQuery", "logs:StopQuery", "logs:GetQueryResults", "logs:DescribeLogGroups"],
                "Resource": [group_arn, f"{group_arn}:*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="run-alarm-query", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-alarm-query"), "NoSuchEntity")
    )
    return arn


def _put_log_alarm(cw, name: str, query: str, group: str, role_arn: str) -> None:
    """PutLogAlarm, retried a bounded number of times while the new role propagates."""
    for attempt in range(6):
        try:
            cw.put_log_alarm(
                AlarmName=name,
                ScheduledQueryConfiguration={
                    "QueryString": query,
                    "LogGroupIdentifiers": [group],
                    "ScheduledQueryRoleARN": role_arn,
                    "AggregationExpression": "count(*)",
                    "ScheduleConfiguration": {"ScheduleExpression": "rate(10 minutes)", "StartTimeOffset": 600},
                },
                QueryResultsToEvaluate=1,
                QueryResultsToAlarm=1,
                Threshold=5.0,
                ComparisonOperator="GreaterThanThreshold",
                ActionsEnabled=False,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or attempt == 5:
                raise
            time.sleep(2 * 2**attempt)


def _until_refused(read, ctx):
    """Repeat ``read`` until it raises, inside a bounded window; the deletion it waits for is async."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(60.0, left - 30.0 if left is not None else 60.0)
    while True:
        result = read()
        if time.monotonic() > deadline:
            return result
        time.sleep(2)


def _log_alarms(cw, name: str) -> list:
    return cw.describe_alarms(AlarmNames=[name], AlarmTypes=["LogAlarm"])["LogAlarms"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log alarm owns a Logs scheduled query: re-putting the alarm rewrites that same query in place,
    and deleting the alarm deletes the query, so Logs no longer finds it.
    """
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real-xsvc-logalarm/")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    listed = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group]
    assert len(listed) == 1, f"DescribeLogGroups listed {len(listed)} groups named the new group"
    group_arn = listed[0]["logGroupArn"]
    assert re.fullmatch(r"arn:aws[a-z-]*:logs:[a-z0-9-]+:\d{12}:log-group:" + re.escape(group), group_arn), (
        f"logGroupArn has an unexpected shape: {group_arn!r}"
    )
    role_arn = _query_role(ctx, group_arn)

    alarm = ctx.unique_name("sim2real-xsvc-logalarm-")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[alarm]), "ResourceNotFound"))
    _put_log_alarm(cw, alarm, _FIRST_QUERY, group, role_arn)

    first = _log_alarms(cw, alarm)
    assert len(first) == 1, f"DescribeAlarms(LogAlarm) listed {len(first)} alarms after PutLogAlarm, expected 1"
    query_arn = first[0]["ScheduledQueryConfiguration"].get("QueryARN", "")
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:logs:{re.escape(ctx.region)}:{ctx.account}:scheduled-query:[0-9a-f-]{{36}}", query_arn
    ), f"QueryARN is not a scheduled-query ARN in this account and Region: {query_arn!r}"

    managed = logs.get_scheduled_query(identifier=query_arn)
    assert managed["scheduledQueryArn"] == query_arn, (
        f"GetScheduledQuery answered for another query: {managed['scheduledQueryArn']!r}"
    )
    # The alarm's query is the documented AWS managed scheduled query (ScheduleType AWS_MANAGED):
    # https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-log.html
    assert managed["scheduleType"] == "AWS_MANAGED", f"scheduleType was {managed['scheduleType']!r}, expected AWS_MANAGED"
    assert managed["name"] == f"aws/cloudwatch/{alarm}", (
        f"the managed query is named {managed['name']!r}, expected 'aws/cloudwatch/' plus the alarm name"
    )
    assert managed["queryString"] == _FIRST_QUERY, f"managed queryString {managed['queryString']!r}"
    assert managed["logGroupIdentifiers"] == [group], f"managed logGroupIdentifiers {managed['logGroupIdentifiers']!r}"
    assert managed["executionRoleArn"] == role_arn, "the managed query does not run under the alarm's query role"

    _put_log_alarm(cw, alarm, _SECOND_QUERY, group, role_arn)
    second = _log_alarms(cw, alarm)
    assert len(second) == 1, f"DescribeAlarms(LogAlarm) listed {len(second)} alarms after the overwrite"
    sq = second[0]["ScheduledQueryConfiguration"]
    assert sq.get("QueryARN") == query_arn, (
        "re-putting the alarm must keep its scheduled query, but QueryARN changed "
        f"(present: {bool(sq.get('QueryARN'))})"
    )
    assert sq["QueryString"] == _SECOND_QUERY, f"the alarm kept QueryString {sq['QueryString']!r}"
    assert second[0]["StateUpdatedTimestamp"] == first[0]["StateUpdatedTimestamp"], (
        f"an overwrite moved StateUpdatedTimestamp from {first[0]['StateUpdatedTimestamp']!r} "
        f"to {second[0]['StateUpdatedTimestamp']!r}"
    )
    assert second[0]["AlarmConfigurationUpdatedTimestamp"] > first[0]["AlarmConfigurationUpdatedTimestamp"], (
        f"AlarmConfigurationUpdatedTimestamp did not advance: {first[0]['AlarmConfigurationUpdatedTimestamp']!r} "
        f"then {second[0]['AlarmConfigurationUpdatedTimestamp']!r}"
    )
    rewritten = logs.get_scheduled_query(identifier=query_arn)
    assert rewritten["queryString"] == _SECOND_QUERY, (
        f"Logs still runs {rewritten['queryString']!r} after the alarm was re-put with a new query"
    )

    cw.delete_alarms(AlarmNames=[alarm])
    gone = _log_alarms(cw, alarm)
    assert gone == [], f"DescribeAlarms(LogAlarm) still lists {len(gone)} alarm(s) after DeleteAlarms"
    got = _error(lambda: _until_refused(lambda: logs.get_scheduled_query(identifier=query_arn), ctx))
    masked = (got[0], got[1].replace(query_arn, "<query-arn>"))
    assert masked == ("ResourceNotFoundException", "Scheduled query with identifier <query-arn> not found"), (
        f"GetScheduledQuery on the deleted alarm's query answered {masked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
