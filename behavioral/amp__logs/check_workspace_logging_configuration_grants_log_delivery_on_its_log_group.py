"""workspace-logging-configuration-grants-log-delivery-on-its-log-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "workspace-logging-configuration-grants-log-delivery-on-its-log-group"
GROUP = "vended-logging"
SERVICES = ["amp", "logs"]

_DELIVERY = "delivery.logs.amazonaws.com"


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


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _workspace_status(amp, workspace_id: str) -> str:
    return amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"]


def _delete_workspace(amp, workspace_id: str) -> None:
    """Delete the workspace and wait until it is gone, so its log delivery stops first."""
    amp.delete_workspace(workspaceId=workspace_id)
    deadline = time.monotonic() + 240
    while True:
        try:
            _workspace_status(amp, workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("workspace still present 240s after its delete")
        time.sleep(2)


def _delete_logging(amp, workspace_id: str) -> None:
    """Delete the logging configuration and wait until DescribeLoggingConfiguration no longer finds it."""
    amp.delete_logging_configuration(workspaceId=workspace_id)
    deadline = time.monotonic() + 180
    while True:
        try:
            amp.describe_logging_configuration(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("logging configuration still present 180s after its delete")
        time.sleep(2)


def _delivery_grants(logs, group_arn: str) -> list:
    """Statements of the log group's own resource policy that let log delivery write to it."""
    found = []
    resp = logs.describe_resource_policies(resourceArn=group_arn, policyScope="RESOURCE")
    for pol in resp.get("resourcePolicies", []):
        doc = json.loads(pol["policyDocument"])
        statements = doc["Statement"]
        if isinstance(statements, dict):
            statements = [statements]
        for st in statements:
            principals = st.get("Principal", {}).get("Service", [])
            if isinstance(principals, str):
                principals = [principals]
            if st.get("Effect") == "Allow" and _DELIVERY in principals:
                found.append(st)
    return found


@tags("axis:happy-path", "cap:c3", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A workspace logging configuration that turns ACTIVE leaves its log group with a resource
    policy letting the log delivery service create streams and put events in that group.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/CW-logs.html
    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-CWL.html
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-amplog-")
    group = f"/aws/vendedlogs/{name}"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    mine = [g for g in listed if g["logGroupName"] == group]
    assert len(mine) == 1, f"expected the new log group once in DescribeLogGroups, got {len(mine)}"
    star_arn = mine[0]["arn"]
    assert star_arn.endswith(f":log-group:{group}:*"), (
        f"log group arn does not end with its name and ':*': {star_arn[-80:]!r}"
    )
    group_arn = star_arn[: -len(":*")]

    before = _delivery_grants(logs, group_arn)
    assert before == [], f"a fresh log group already grants log delivery: {before!r}"

    ws = amp.create_workspace(alias=name, tags={"sim2real": CHECK})
    workspace_id = ws["workspaceId"]
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _delete_workspace(amp, w),
                             "ResourceNotFoundException"))
    _wait_for(lambda: _workspace_status(amp, workspace_id), lambda s: s == "ACTIVE",
              "workspace ACTIVE", 300)

    created = amp.create_logging_configuration(workspaceId=workspace_id, logGroupArn=star_arn)
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _delete_logging(amp, w),
                             "ResourceNotFoundException"))
    assert created["status"]["statusCode"] in ("CREATING", "ACTIVE"), (
        f"CreateLoggingConfiguration answered status {created['status']!r}"
    )

    def _logging_state():
        meta = amp.describe_logging_configuration(workspaceId=workspace_id)["loggingConfiguration"]
        code = meta["status"]["statusCode"]
        if code in ("CREATION_FAILED", "UPDATE_FAILED"):
            raise AssertionError(f"logging configuration reached {code!r}")
        return meta

    meta = _wait_for(_logging_state, lambda m: m["status"]["statusCode"] == "ACTIVE",
                     "logging configuration ACTIVE", 300)
    assert meta["logGroupArn"] == star_arn, (
        f"logging configuration names log group {meta['logGroupArn'][-80:]!r}, not the one given"
    )
    assert meta["workspace"] == workspace_id, "logging configuration names another workspace"

    grants = _wait_for(lambda: _delivery_grants(logs, group_arn), bool,
                       "a log-delivery grant on the log group", 120)
    actions = set()
    resources = set()
    for st in grants:
        act = st.get("Action", [])
        actions.update([act] if isinstance(act, str) else act)
        res = st.get("Resource", [])
        resources.update([res] if isinstance(res, str) else res)
    assert {"logs:CreateLogStream", "logs:PutLogEvents"} <= actions, (
        f"log delivery grant allows {sorted(actions)!r}, expected CreateLogStream and PutLogEvents"
    )
    assert any(r.startswith(group_arn + ":") for r in resources), (
        f"log delivery grant covers {len(resources)} resource(s), none inside the configured group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
