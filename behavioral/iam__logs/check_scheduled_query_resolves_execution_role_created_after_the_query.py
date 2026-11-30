"""scheduled-query-resolves-execution-role-created-after-the-query."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-query-resolves-execution-role-created-after-the-query"
GROUP = "scheduled-query-role"
SERVICES = ["iam", "logs"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "logs.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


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


def _query_policy(region: str, account: str, group: str) -> str:
    """Least-privilege Logs Insights permissions on the one log group the query reads."""
    group_arn = f"arn:aws:logs:{region}:{account}:log-group:{group}:*"
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["logs:StartQuery", "logs:StopQuery", "logs:GetQueryResults"],
                    "Resource": group_arn,
                },
                {
                    "Effect": "Allow",
                    "Action": ["logs:DescribeLogGroups", "logs:GetQueryResults"],
                    "Resource": "*",
                },
            ],
        }
    )


def _completed_run(logs, arn: str, since_s: int, budget_s: float) -> dict:
    """The first execution of ``arn`` whose status is Complete; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    seen: list = []
    while True:
        history = logs.get_scheduled_query_history(
            identifier=arn, startTime=since_s, endTime=int(time.time()) + 120
        )
        seen = [r.get("executionStatus") for r in history.get("triggerHistory", [])]
        for record in history.get("triggerHistory", []):
            if record.get("executionStatus") == "Complete":
                return record
        if time.monotonic() > deadline:
            raise AssertionError(f"no Complete execution within {budget_s}s; statuses {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _left(ctx) -> float:
    """Seconds the runner leaves this check; 600 outside a runner's budget."""
    left = ctx.time_left()
    return 600.0 if left is None else left


def _role_use(iam, name: str, budget_s: float) -> dict:
    """The role's RoleLastUsed once IAM reports a LastUsedDate; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        used = iam.get_role(RoleName=name)["Role"].get("RoleLastUsed", {})
        if used.get("LastUsedDate"):
            return used
        if time.monotonic() > deadline:
            raise AssertionError(f"IAM reported no use of the execution role within {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A scheduled query stores its executionRoleArn by name and resolves the role when it runs:
    a role created only later is assumed by the run, which returns the group's events.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/scheduled-queries-concepts.html
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    budget = _left(ctx)

    group = ctx.unique_name("sim2real-xsvc-sqlate-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    stream = "events"
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    marker = f"late-role-{uuid.uuid4().hex}"
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": int(time.time() * 1000), "message": f"order failed {marker}"}],
    )

    role_name = ctx.unique_name("sim2real-xsvc-sqlate-")
    role_arn = f"arn:aws:iam::{ctx.account}:role/{role_name}"
    query_name = ctx.unique_name("sim2real-xsvc-sqlate-q-")
    created = logs.create_scheduled_query(
        name=query_name,
        queryLanguage="CWLI",
        queryString=f"fields @message | filter @message like /{marker}/",
        scheduleExpression="cron(* * * * ? *)",
        logGroupIdentifiers=[group],
        startTimeOffset=3600,
        executionRoleArn=role_arn,
        state="DISABLED",
        tags={"sim2real": CHECK},
    )
    arn = created["scheduledQueryArn"]
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_scheduled_query(identifier=arn), "ResourceNotFoundException")
    )
    stored = logs.get_scheduled_query(identifier=arn)
    assert (stored["executionRoleArn"], stored["state"]) == (role_arn, "DISABLED"), (
        f"before the role exists the query reads back "
        f"{(stored['executionRoleArn'] == role_arn, stored['state'])!r} (role matches, state)"
    )

    role_created = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["CreateDate"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="insights-on-one-group",
        PolicyDocument=_query_policy(ctx.region, ctx.account, group),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="insights-on-one-group"),
            "NoSuchEntity",
        )
    )
    # The waiter returns once IAM serves the role, before the query is allowed to run.
    iam.get_waiter("role_exists").wait(
        RoleName=role_name, WaiterConfig={"Delay": 2, "MaxAttempts": 30}
    )
    # fixed-wait: IAM exposes no condition saying the new trust is assumable by the service
    time.sleep(10)
    unused = iam.get_role(RoleName=role_name)["Role"].get("RoleLastUsed", {})
    assert "LastUsedDate" not in unused, "IAM reports a use of the role before the query ran"

    enabled_at = int(time.time())
    logs.update_scheduled_query(
        identifier=arn,
        queryLanguage="CWLI",
        queryString=f"fields @message | filter @message like /{marker}/",
        scheduleExpression="cron(* * * * ? *)",
        logGroupIdentifiers=[group],
        startTimeOffset=3600,
        executionRoleArn=role_arn,
        state="ENABLED",
    )

    record = _completed_run(logs, arn, enabled_at - 60, min(240.0, budget - 60))
    results = logs.get_query_results(queryId=record["queryId"])
    messages = [
        field["value"]
        for row in results["results"]
        for field in row
        if field.get("field") == "@message"
    ]
    assert messages == [f"order failed {marker}"], (
        f"the run under the later-created role returned @message values {messages!r}, "
        f"expected exactly the one event written to the group"
    )

    # The run assumed the named role: IAM records its use, in this Region, after it was created.
    used = _role_use(iam, role_name, _left(ctx) - 60)
    assert (used["LastUsedDate"] >= role_created, used.get("Region")) == (True, ctx.region), (
        f"the execution role's last use reads after-create {used['LastUsedDate'] >= role_created}, "
        f"Region {used.get('Region')!r}, expected {ctx.region!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
