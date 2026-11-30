"""update-scheduled-query-execution-role-swap-runs-under-new-role."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-scheduled-query-execution-role-swap-runs-under-new-role"
GROUP = "scheduled-query-role"
SERVICES = ["iam", "logs"]

_ASSUMED_BY_LOGS = json.dumps(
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
)
_POLICY = "run-insights-query"
_PATH = "/sim2real/scheduled/"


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


def _make_role(ctx, iam, name: str, group: str, path: str) -> str:
    """A logs-trusted role allowed to run Insights queries on ``group``; returns its ARN."""
    arn = iam.create_role(
        RoleName=name,
        Path=path,
        AssumeRolePolicyDocument=_ASSUMED_BY_LOGS,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    scoped = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}:*"
    iam.put_role_policy(
        RoleName=name,
        PolicyName=_POLICY,
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["logs:StartQuery", "logs:StopQuery"],
                        "Resource": scoped,
                    },
                    {
                        "Effect": "Allow",
                        "Action": ["logs:GetQueryResults", "logs:DescribeLogGroups"],
                        "Resource": "*",
                    },
                ],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY), "NoSuchEntity")
    )
    return arn


def _spec(group: str, marker: str, role_arn: str, state: str) -> dict:
    return {
        "queryLanguage": "CWLI",
        "queryString": f"fields @message | filter @message like /{marker}/ | sort @timestamp asc",
        "scheduleExpression": "cron(* * * * ? *)",
        "logGroupIdentifiers": [group],
        "startTimeOffset": 3600,
        "executionRoleArn": role_arn,
        "state": state,
    }


def _first_complete(logs, arn: str, after_s: int, budget_s: float) -> dict:
    """The first Complete execution of ``arn`` triggered at or after ``after_s``; raises once
    ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        records = logs.get_scheduled_query_history(
            identifier=arn, startTime=after_s - 60, endTime=int(time.time()) + 120
        ).get("triggerHistory", [])
        done = [
            r
            for r in records
            if r.get("executionStatus") == "Complete" and r.get("triggeredTimestamp", 0) >= after_s
        ]
        if done:
            return done[0]
        if time.monotonic() > deadline:
            seen = [
                (r.get("executionStatus"), r.get("triggeredTimestamp", 0) - after_s)
                for r in records
            ]
            raise AssertionError(
                f"no Complete execution after enabling in {budget_s}s; "
                f"saw (status, seconds after enabling) {seen!r}"
            )
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _gone(iam, name: str) -> tuple[str, str]:
    """The (code, message) GetRole answers for ``name`` once IAM stops serving it, polled a
    bounded number of times; raises when the role is still served."""
    for attempt in range(8):
        try:
            iam.get_role(RoleName=name)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        time.sleep(min(2.0 * 1.5**attempt, 15.0))
    raise AssertionError("IAM still serves the deleted first role")


def _left(ctx) -> float:
    """Seconds the runner leaves this check; 600 outside a runner's budget."""
    left = ctx.time_left()
    return 600.0 if left is None else left


def _last_use(iam, name: str, budget_s: float) -> dict:
    """RoleLastUsed of ``name`` as soon as it carries a LastUsedDate; raises once ``budget_s``
    is spent."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        record = iam.get_role(RoleName=name)["Role"].get("RoleLastUsed", {})
        if record.get("LastUsedDate"):
            return record
        if time.monotonic() > deadline:
            raise AssertionError(f"no use of the second role reported in {budget_s}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateScheduledQuery replaces the execution role: with the first role deleted, the query
    runs by assuming the second, path-qualified role and returns the group's events in order.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/scheduled-queries-concepts.html
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    budget = _left(ctx)

    group = ctx.unique_name("sim2real-xsvc-sqswap-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName="app")
    marker = uuid.uuid4().hex
    base_ms = int(time.time() * 1000)
    lines = [f"step {i} {marker}" for i in (1, 2)]
    logs.put_log_events(
        logGroupName=group,
        logStreamName="app",
        logEvents=[{"timestamp": base_ms + i, "message": m} for i, m in enumerate(lines)],
    )

    first_name = ctx.unique_name("sim2real-xsvc-sqswap-a-")
    second_name = ctx.unique_name("sim2real-xsvc-sqswap-b-")
    first_arn = _make_role(ctx, iam, first_name, group, "/")
    second_arn = _make_role(ctx, iam, second_name, group, _PATH)
    assert second_arn == f"arn:aws:iam::{ctx.account}:role{_PATH}{second_name}", (
        f"the path-qualified role ARN does not carry its path: {second_arn.split(':')[-1]!r}"
    )

    query = ctx.unique_name("sim2real-xsvc-sqswap-q-")
    arn = logs.create_scheduled_query(
        name=query, tags={"sim2real": CHECK}, **_spec(group, marker, first_arn, "DISABLED")
    )["scheduledQueryArn"]
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_scheduled_query(identifier=arn), "ResourceNotFoundException")
    )

    # The swap lands while the query is disabled, so no run can start under the first role.
    updated = logs.update_scheduled_query(
        identifier=arn, **_spec(group, marker, second_arn, "DISABLED")
    )
    assert updated["executionRoleArn"] == second_arn, (
        "UpdateScheduledQuery answered with an executionRoleArn other than the second role "
        f"(matches first: {updated['executionRoleArn'] == first_arn})"
    )
    read = logs.get_scheduled_query(identifier=arn)
    assert (read["executionRoleArn"], read["state"]) == (second_arn, "DISABLED"), (
        f"GetScheduledQuery after the swap: second role {read['executionRoleArn'] == second_arn}, "
        f"first role {read['executionRoleArn'] == first_arn}, state {read['state']!r}"
    )

    iam.delete_role_policy(RoleName=first_name, PolicyName=_POLICY)
    iam.delete_role(RoleName=first_name)
    code, message = _gone(iam, first_name)
    assert (
        code == "NoSuchEntity"
        and message.startswith("The role with name ")
        and message.endswith(" cannot be found.")
        and first_name in message
    ), f"GetRole on the deleted first role answered {code!r}, naming it: {first_name in message}"
    fresh = iam.get_role(RoleName=second_name)["Role"]
    assert "LastUsedDate" not in fresh.get("RoleLastUsed", {}), (
        "IAM reports a use of the second role before the query was enabled"
    )
    # fixed-wait: IAM exposes no condition saying the new trust is assumable by the service
    time.sleep(10)

    enabled_s = int(time.time())
    logs.update_scheduled_query(identifier=arn, **_spec(group, marker, second_arn, "ENABLED"))
    record = _first_complete(logs, arn, enabled_s, min(240.0, budget - 60))
    rows = logs.get_query_results(queryId=record["queryId"])["results"]
    messages = [f["value"] for row in rows for f in row if f.get("field") == "@message"]
    assert messages == lines, (
        f"the run under the second role returned {messages!r}, expected {lines!r} in time order"
    )

    # Only the second role is left to run under, and IAM records its use in this Region.
    use = _last_use(iam, second_name, _left(ctx) - 60)
    after_create = use["LastUsedDate"] >= fresh["CreateDate"]
    assert (after_create, use.get("Region")) == (True, ctx.region), (
        f"the second role's last use reads after-create {after_create}, "
        f"Region {use.get('Region')!r}, expected {ctx.region!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
