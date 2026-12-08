"""list-scheduled-queries-max-results-one-walks-own-queries-by-token."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-scheduled-queries-max-results-one-walks-own-queries-by-token"
GROUP = "pagination"
SERVICES = ["logs"]

_TAG = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap_s: float, floor_s: float = 20.0) -> float:
    """Seconds a wait may take: ``cap_s`` trimmed to the check's remaining time, never below a floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(floor_s, min(cap_s, left - 60.0))


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _create_query(ctx, logs, name: str, group_arn: str, role_arn: str) -> str:
    """A disabled daily scheduled query; retried until a deadline while the new role is not yet usable."""
    deadline = time.monotonic() + _wait_budget(ctx, 90.0)
    delay = 2.0
    while True:
        try:
            return logs.create_scheduled_query(
                name=name,
                queryLanguage="CWLI",
                queryString="fields @timestamp, @message | limit 5",
                logGroupIdentifiers=[group_arn],
                scheduleExpression="cron(0 3 * * ? *)",
                startTimeOffset=300,
                executionRoleArn=role_arn,
                state="DISABLED",
                tags=_TAG,
            )["scheduledQueryArn"]
        except ClientError as exc:
            # IAM propagation: the service may not yet see the role it was just handed.
            if exc.response["Error"]["Code"] not in ("ValidationException", "ResourceNotFoundException"):
                raise
            if time.monotonic() + delay > deadline:
                raise AssertionError(f"CreateScheduledQuery for {name!r} was still refused at the deadline: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _own_listed(logs, own: set[str]) -> set[str]:
    """Own query names that an unpaged walk of ListScheduledQueries returns."""
    seen: set[str] = set()
    for page in logs.get_paginator("list_scheduled_queries").paginate():
        seen.update(q["name"] for q in page["scheduledQueries"] if q["name"] in own)
    return seen


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListScheduledQueries with maxResults=1 returns one query and a nextToken; following each
    token reaches both of the caller's queries, none twice, and the last page carries no token.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_ListScheduledQueries.html
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")

    group = ctx.unique_name("sim2real-sqpage-lg-")
    logs.create_log_group(logGroupName=group, tags=_TAG)
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    group_arn = next(
        g["arn"]
        for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:logs:{ctx.region}:{ctx.account}:log-group:{re.escape(group)}:\*", group_arn
    ), f"log group ARN has an unexpected shape: {group_arn!r}"
    group_arn = group_arn[: -len(":*")]

    role = ctx.unique_name("sim2real-sqpage-role-")
    policy = "run-insights-query"
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "logs.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"role ARN has an unexpected shape: {role_arn!r}"
    )
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": [
                            "logs:StartQuery",
                            "logs:StopQuery",
                            "logs:GetQueryResults",
                            "logs:DescribeLogGroups",
                        ],
                        "Resource": f"{group_arn}:*",
                    }
                ],
            }
        ),
    )

    base = ctx.unique_name("sim2real-sqpage-q-")
    own = {f"{base}-one", f"{base}-two"}
    for name in sorted(own):
        arn = _create_query(ctx, logs, name, group_arn, role_arn)
        ctx.on_cleanup(
            _teardown(
                lambda a=arn: logs.delete_scheduled_query(identifier=a), "ResourceNotFoundException"
            )
        )
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:logs:{ctx.region}:{ctx.account}:scheduled-query:\S+", arn
        ), f"scheduled query ARN has an unexpected shape: {arn!r}"

    deadline = time.monotonic() + _wait_budget(ctx, 60.0)
    while (listed := _own_listed(logs, own)) != own:
        if time.monotonic() > deadline:
            raise AssertionError(f"an unpaged walk listed {sorted(listed)!r} of {sorted(own)!r}")
        time.sleep(2)

    first = logs.list_scheduled_queries(maxResults=1)
    first_names = [q["name"] for q in first["scheduledQueries"]]
    assert len(first_names) == 1, f"maxResults=1 returned {len(first_names)} queries: {first_names!r}"
    token = first.get("nextToken")
    assert token, f"a full first page with 2 or more queries listed carried no nextToken: {sorted(first)!r}"

    walked = list(first_names)
    walk_deadline = time.monotonic() + _wait_budget(ctx, 120.0)
    while token:
        if time.monotonic() > walk_deadline:
            raise AssertionError(f"the listing still carried a nextToken at the deadline; read {len(walked)}")
        page = logs.list_scheduled_queries(maxResults=1, nextToken=token)
        names = [q["name"] for q in page["scheduledQueries"]]
        assert len(names) <= 1, f"a maxResults=1 page returned {len(names)} queries: {names!r}"
        walked.extend(names)
        token = page.get("nextToken")

    mine = [n for n in walked if n in own]
    assert len(mine) == len(set(mine)), f"an own query was returned twice across pages: {mine!r}"
    assert set(mine) == own, f"the pages held own queries {sorted(mine)!r}, expected {sorted(own)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
