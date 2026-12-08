"""delete-alarms-batch-with-log-alarm-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-alarms-batch-with-log-alarm-rejected"
GROUP = "alarm-deletion"
SERVICES = ["cloudwatch"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _names(cw, names: list[str]) -> set[str]:
    """Names among ``names`` that DescribeAlarms reports, of any alarm type."""
    resp = cw.describe_alarms(
        AlarmNames=names, AlarmTypes=["MetricAlarm", "CompositeAlarm", "LogAlarm"]
    )
    found = set()
    for key in ("MetricAlarms", "CompositeAlarms", "LogAlarms"):
        found.update(a["AlarmName"] for a in resp.get(key, []))
    return found


def _query_role(ctx, iam, log_group_arn: str) -> str:
    """A role CloudWatch Logs assumes to run the alarm's query against one log group only."""
    name = ctx.unique_name("sim2real-behav-cw-lgq-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["logs:StartQuery", "logs:GetQueryResults", "logs:StopQuery"],
             "Resource": [log_group_arn, f"{log_group_arn}:*"]},
            {"Effect": "Allow", "Action": ["logs:GetQueryResults", "logs:StopQuery"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="query-one-group", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="query-one-group"), "NoSuchEntity"
    ))
    return arn


def _put_log_alarm(ctx, cw, name: str, group: str, role_arn: str) -> None:
    """Create the log alarm, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            cw.put_log_alarm(
                AlarmName=name,
                ActionsEnabled=False,
                ScheduledQueryConfiguration={
                    "QueryString": "fields @message | filter @message like /FAIL/",
                    "LogGroupIdentifiers": [group],
                    "ScheduledQueryRoleARN": role_arn,
                    "AggregationExpression": "count(*)",
                    "ScheduleConfiguration": {"ScheduleExpression": "rate(15 minutes)",
                                              "StartTimeOffset": 900},
                },
                QueryResultsToEvaluate=2,
                QueryResultsToAlarm=1,
                Threshold=5.0,
                ComparisonOperator="GreaterThanThreshold",
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            # IAM propagation of a role created moments ago exposes no condition to poll.
            if code not in ("ValidationError", "AccessDenied", "InvalidParameterValue") or attempt == 7:
                raise
            if delay > ctx.time_left() - 30:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteAlarms refuses a log alarm batched with a metric alarm or another log alarm, deleting
    nothing, while a never-created or already-deleted name is no refusal; one by one they go.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/APIReference/API_DeleteAlarms.html
    """
    cw = ctx.client("cloudwatch")
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    group = ctx.unique_name("/sim2real/behav-cw-lga-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"
    role_arn = _query_role(ctx, iam, group_arn)

    metric_alarm = ctx.unique_name("sim2real-behav-cw-ma-")
    cw.put_metric_alarm(
        AlarmName=metric_alarm, Namespace="Sim2Real/AlarmDeletion", MetricName="Failures",
        Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=1.0,
        ComparisonOperator="GreaterThanThreshold", ActionsEnabled=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[metric_alarm]), "ResourceNotFound"))

    log_alarm = ctx.unique_name("sim2real-behav-cw-la-")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[log_alarm]), "ResourceNotFound"))
    _put_log_alarm(ctx, cw, log_alarm, group, role_arn)

    second = ctx.unique_name("sim2real-behav-cw-lb-")
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[second]), "ResourceNotFound"))
    _put_log_alarm(ctx, cw, second, group, role_arn)

    every = [metric_alarm, log_alarm, second]
    _until(ctx, lambda: _names(cw, every) == set(every), "all three alarms to be listed")

    never = ctx.unique_name("sim2real-behav-cw-never-")
    cw.delete_alarms(AlarmNames=[never])
    assert _names(cw, every) == set(every), (
        f"deleting a never-created name removed other alarms; left {sorted(_names(cw, every))!r}"
    )

    mixed = _refusal(lambda: cw.delete_alarms(AlarmNames=[metric_alarm, log_alarm]))
    assert mixed == (
        "ValidationError",
        "Cannot delete log alarms together with metric or composite alarms in the same request",
        400,
    ), f"a metric alarm and a log alarm in one DeleteAlarms gave {mixed!r}"

    pair = _refusal(lambda: cw.delete_alarms(AlarmNames=[log_alarm, second]))
    assert pair == (
        "ValidationError",
        "Cannot delete [2] Log Alarms as only one log alarm delete is allowed in single request",
        400,
    ), f"two log alarms in one DeleteAlarms gave {pair!r}"

    left = _names(cw, every)
    assert left == set(every), f"a refused DeleteAlarms still removed alarms; left {sorted(left)!r}"

    cw.delete_alarms(AlarmNames=[log_alarm])
    cw.delete_alarms(AlarmNames=[second])
    cw.delete_alarms(AlarmNames=[metric_alarm])
    _until(ctx, lambda: not _names(cw, every), "every alarm to be gone after one-by-one deletes")

    cw.delete_alarms(AlarmNames=[log_alarm])
    assert not _names(cw, every), f"re-deleting a gone log alarm left {sorted(_names(cw, every))!r}"


def _until(ctx, cond, what: str) -> None:
    """Poll ``cond`` until it holds, within the check's remaining time."""
    deadline = time.monotonic() + max(10.0, min(120.0, ctx.time_left() - 60))
    while True:
        if cond():
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(1.0)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
