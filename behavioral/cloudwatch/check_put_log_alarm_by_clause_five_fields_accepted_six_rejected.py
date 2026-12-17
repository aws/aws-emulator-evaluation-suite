"""put-log-alarm-by-clause-five-fields-accepted-six-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-log-alarm-by-clause-five-fields-accepted-six-rejected"
GROUP = "log-alarms"
SERVICES = ["cloudwatch"]

_FIELDS = ["region", "tier", "shard", "verb", "status", "zone"]
_QUERY = 'fields @message | parse @message "* * * * * *" as region, tier, shard, verb, status, zone'
_TAG = [{"Key": "sim2real", "Value": "log-alarm-by-limit"}]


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _query_role(ctx, group_arn: str) -> str:
    """A role CloudWatch Logs assumes to run the alarm's scheduled query on one log group."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-labyrole-")[:64]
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


def _put(cw, name: str, group: str, role: str, by: list[str]) -> dict:
    return cw.put_log_alarm(
        AlarmName=name,
        ScheduledQueryConfiguration={
            "QueryString": _QUERY,
            "LogGroupIdentifiers": [group],
            "ScheduledQueryRoleARN": role,
            "ScheduleConfiguration": {"ScheduleExpression": "rate(5 minutes)", "StartTimeOffset": 300},
            "AggregationExpression": "count(*) by " + ", ".join(by),
        },
        QueryResultsToEvaluate=1,
        QueryResultsToAlarm=1,
        Threshold=10.0,
        ComparisonOperator="GreaterThanThreshold",
        Tags=_TAG,
    )


def _log_alarms(cw, name: str) -> list[dict]:
    return cw.describe_alarms(AlarmNames=[name], AlarmTypes=["LogAlarm"])["LogAlarms"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log alarm's aggregation BY clause takes at most 5 fields: 5 are stored as written, and 6
    are refused both for a new alarm and as an overwrite that leaves the 5-field alarm unchanged.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/alarm-limits.html
    """
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-laby-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": "log-alarm-by-limit"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    group_arn = next(
        g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    ).removesuffix(":*")
    role = _query_role(ctx, group_arn)

    five = _FIELDS[:5]
    accepted = ctx.unique_name("sim2real-laby-five-")
    # IAM propagation exposes no condition to poll: retry the first use of the new role, bounded.
    for attempt in range(8):
        try:
            _put(cw, accepted, group, role, five)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[accepted]), "ResourceNotFound"))

    stored = _log_alarms(cw, accepted)
    assert len(stored) == 1, f"the 5-field log alarm should be listed once, got {stored!r}"
    want = "count(*) by " + ", ".join(five)
    got = stored[0]["ScheduledQueryConfiguration"]["AggregationExpression"]
    assert got == want, f"stored AggregationExpression {got!r}, expected {want!r}"

    six_msg = (
        "Invalid aggregation expression: BY clause supports a maximum of 5 grouping fields, "
        f"found 6. Expression: count(*) by {', '.join(_FIELDS)}"
    )
    refused = ctx.unique_name("sim2real-laby-six-")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[refused]), "ResourceNotFound"))
    err = _refusal(lambda: _put(cw, refused, group, role, _FIELDS))
    assert err == ("ValidationError", six_msg), f"6 BY fields on a new alarm answered {err!r}"
    assert _log_alarms(cw, refused) == [], "the refused 6-field alarm must not exist"

    err = _refusal(lambda: _put(cw, accepted, group, role, _FIELDS))
    assert err == ("ValidationError", six_msg), f"6 BY fields as an overwrite answered {err!r}"
    after = _log_alarms(cw, accepted)
    kept = after[0]["ScheduledQueryConfiguration"]["AggregationExpression"] if after else None
    assert kept == want, f"a refused overwrite changed the stored expression to {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
