"""list-scheduled-queries-item-matches-get-across-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-scheduled-queries-item-matches-get-across-update"
GROUP = "scheduled-queries"
SERVICES = ["logs", "iam", "s3"]

_FIELDS = (
    "creationTime", "destinationConfiguration", "lastUpdatedTime", "name", "scheduleExpression",
    "scheduleType", "scheduledQueryArn", "state", "timezone",
)
# a disabled query never runs, so neither view reports an execution
_NEVER_RUN = ("lastExecutionStatus", "lastTriggeredTime")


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


def _execution_role(ctx, iam, group_arn: str, bucket: str) -> str:
    """A role CloudWatch Logs may assume to run the query and write its results."""
    name = ctx.unique_name("sim2real-sqr-")
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "logs.amazonaws.com"},
                           "Action": "sts:AssumeRole",
                           "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="run-and-write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["logs:StartQuery", "logs:GetQueryResults"],
             "Resource": [group_arn, f"{group_arn}:*"]},
            {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        ],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-and-write"), "NoSuchEntity"))
    return role["Arn"]


def _summary(logs, arn: str) -> dict | None:
    for page in logs.get_paginator("list_scheduled_queries").paginate():
        for q in page.get("scheduledQueries", []):
            if q["scheduledQueryArn"] == arn:
                return q
    return None


def _agreeing(logs, arn: str, budget_s: float = 60.0) -> tuple[dict, dict]:
    """Poll until the listed summary and GetScheduledQuery agree on every shared field."""
    deadline = time.monotonic() + budget_s
    while True:
        item = _summary(logs, arn)
        got = logs.get_scheduled_query(identifier=arn)
        diff = None if item is None else {
            f: (item.get(f), got.get(f)) for f in _FIELDS if item.get(f) != got.get(f)
        }
        if diff == {}:
            return item, got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListScheduledQueries and GetScheduledQuery never agreed in {budget_s}s: "
                f"{'not listed' if item is None else diff!r}"
            )
        time.sleep(2)


def _stamps(item: dict, got: dict) -> tuple[int, int]:
    """``(creationTime, lastUpdatedTime)``, which both views carry as epoch-second integers."""
    for view, where in ((item, "ListScheduledQueries"), (got, "GetScheduledQuery")):
        kinds = {f: type(view.get(f)).__name__ for f in ("creationTime", "lastUpdatedTime")}
        assert kinds == {"creationTime": "int", "lastUpdatedTime": "int"}, (
            f"{where} carries timestamp types {kinds!r}, expected integers"
        )
        ran = {f: view[f] for f in _NEVER_RUN if f in view}
        assert ran == {}, f"{where} reports an execution for a query that never ran: {ran!r}"
    return got["creationTime"], got["lastUpdatedTime"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListScheduledQueries summarises a scheduled query with the same schedule, state, timezone,
    S3 destination and timestamps GetScheduledQuery reports; both follow UpdateScheduledQuery, which
    keeps creationTime and advances lastUpdatedTime.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_ListScheduledQueries.html
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    group = ctx.unique_name("sim2real-sq-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["arn"]
    group_arn = group_arn.removesuffix(":*")

    bucket = ctx.unique_name("sim2real-sq-out-")
    req = {"Bucket": bucket}
    # us-east-1 is the one Region CreateBucket takes no LocationConstraint for
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_arn = _execution_role(ctx, iam, group_arn, bucket)
    destination = {"s3Configuration": {"destinationIdentifier": f"s3://{bucket}/results",
                                       "roleArn": role_arn}}
    spec = {
        "queryLanguage": "CWLI", "queryString": "fields @timestamp, @message | limit 5",
        "logGroupIdentifiers": [group], "scheduleExpression": "cron(15 3 * * ? *)",
        "timezone": "UTC", "startTimeOffset": 3600, "executionRoleArn": role_arn, "state": "DISABLED",
        "destinationConfiguration": destination,
    }
    name = ctx.unique_name("sim2real-sq-")
    created = None
    for attempt in range(8):
        try:
            created = logs.create_scheduled_query(name=name, tags={"sim2real": CHECK}, **spec)
            break
        except ClientError as exc:
            # a just-created role is refused until IAM has propagated it
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    arn = created["scheduledQueryArn"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_scheduled_query(identifier=arn),
                             "ResourceNotFoundException"))

    item, got = _agreeing(logs, arn)
    created_at, updated_at = _stamps(item, got)
    assert created_at <= updated_at, (
        f"the new query was last updated {created_at - updated_at} s before it was created"
    )
    first = {"name": name, "state": "DISABLED", "scheduleExpression": "cron(15 3 * * ? *)",
             "timezone": "UTC", "destinationConfiguration": destination}
    off = {k: got.get(k) for k, v in first.items() if got.get(k) != v}
    assert off == {}, f"the created query reads back {off!r}, sent {first!r}"

    # the stamps count whole seconds, so let one pass before updating
    time.sleep(2)
    spec.update(scheduleExpression="cron(45 4 ? * MON *)", timezone="Europe/Berlin")
    logs.update_scheduled_query(identifier=arn, **spec)
    deadline = time.monotonic() + 60
    while True:
        item, got = _agreeing(logs, arn)
        if got.get("scheduleExpression") == "cron(45 4 ? * MON *)":
            break
        assert time.monotonic() < deadline, (
            f"GetScheduledQuery still reads {got.get('scheduleExpression')!r} after the update"
        )
        time.sleep(2)
    assert (got["timezone"], got["state"], got["name"]) == ("Europe/Berlin", "DISABLED", name), (
        f"updated query reads timezone {got.get('timezone')!r} state {got.get('state')!r}"
    )
    assert got["scheduledQueryArn"] == arn, "the update changed the query's arn"
    created_now, updated_now = _stamps(item, got)
    assert created_now == created_at, (
        f"the update moved creationTime by {created_now - created_at} s"
    )
    assert updated_now > updated_at, (
        f"lastUpdatedTime did not advance across the update: {updated_at} then {updated_now}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
