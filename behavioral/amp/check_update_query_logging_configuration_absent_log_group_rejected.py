"""update-query-logging-configuration-absent-log-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-query-logging-configuration-absent-log-group-rejected"
GROUP = "validation"
SERVICES = ["amp"]


def _rejection(call):
    """``(code, message)`` the ClientError of ``call`` carries; returning normally raises."""
    try:
        out = call()
    except ClientError as exc:
        detail = exc.response["Error"]
        return detail["Code"], detail.get("Message")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _poll(read, satisfied, *, cap_s: float, rest_s: float = 2.0):
    """Read until ``satisfied`` accepts the value; raise quoting the last read after ``cap_s``."""
    stop_at = time.monotonic() + cap_s
    value = read()
    while not satisfied(value):
        if time.monotonic() > stop_at:
            raise AssertionError(f"gave up after {cap_s}s; last read {value!r}")
        time.sleep(rest_s)
        value = read()
    return value


def _drop_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_query_logging(amp, workspace_id: str) -> None:
    """Delete the query logging configuration and wait until it is gone, so the workspace can go."""
    try:
        amp.delete_query_logging_configuration(workspaceId=workspace_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    give_up = time.monotonic() + 180
    while True:
        try:
            amp.describe_query_logging_configuration(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > give_up:
            raise AssertionError("query logging configuration still present 180s after its delete")
        time.sleep(2)


def _log_group_arn(logs, ctx, name: str) -> str:
    """The arn DescribeLogGroups reports for the group ``name``, checked against its documented form."""
    groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    match = [g for g in groups if g["logGroupName"] == name]
    assert len(match) == 1, f"expected one log group named as created, found {len(match)}"
    arn = match[0]["arn"]
    form = rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(name)}(:\*)?"
    assert re.fullmatch(form, arn), "the log group arn is not this account's, region's and name's"
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateQueryLoggingConfiguration naming a log group that does not exist is refused and the
    configured destination is kept; the same update naming an existing group moves it there.
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")

    first_group = ctx.unique_name("/sim2real/amp-qlog-first-")
    logs.create_log_group(logGroupName=first_group, tags={"sim2real": "amp-qlog"})
    ctx.on_cleanup(lambda n=first_group: _drop_log_group(logs, n))
    second_group = ctx.unique_name("/sim2real/amp-qlog-second-")
    logs.create_log_group(logGroupName=second_group, tags={"sim2real": "amp-qlog"})
    ctx.on_cleanup(lambda n=second_group: _drop_log_group(logs, n))
    first_arn = _log_group_arn(logs, ctx, first_group)
    second_arn = _log_group_arn(logs, ctx, second_group)

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-qlog-"), tags={"sim2real": "amp-qlog"}
    )["workspaceId"]
    ctx.on_cleanup(lambda ws=workspace_id: amp.delete_workspace(workspaceId=ws))
    assert re.fullmatch(
        r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", workspace_id
    ), f"workspace id is not ws- and a UUID ({len(workspace_id)} chars)"
    _poll(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda code: code == "ACTIVE",
        cap_s=180,
    )

    def config():
        return amp.describe_query_logging_configuration(workspaceId=workspace_id)[
            "queryLoggingConfiguration"
        ]

    amp.create_query_logging_configuration(
        workspaceId=workspace_id,
        destinations=[{"cloudWatchLogs": {"logGroupArn": first_arn}, "filters": {"qspThreshold": 1000}}],
    )
    ctx.on_cleanup(lambda ws=workspace_id: _remove_query_logging(amp, ws))
    _poll(config, lambda c: c["status"]["statusCode"] == "ACTIVE", cap_s=180)

    absent_name = ctx.unique_name("/sim2real/amp-qlog-absent-")
    absent_arn = first_arn.replace(first_group, absent_name)
    assert absent_arn != first_arn, "the absent log group ARN could not be formed"
    refused = _rejection(
        lambda: amp.update_query_logging_configuration(
            workspaceId=workspace_id,
            destinations=[
                {"cloudWatchLogs": {"logGroupArn": absent_arn}, "filters": {"qspThreshold": 500}}
            ],
        )
    )
    assert refused == ("ValidationException", "Log group destination not found"), (
        f"update to a missing log group answered {refused!r}"
    )

    kept = _poll(config, lambda c: c["status"]["statusCode"] == "ACTIVE", cap_s=120)
    kept_dest = kept["destinations"][0]
    assert kept_dest["cloudWatchLogs"]["logGroupArn"] == first_arn, (
        "the refused update changed the destination log group"
    )
    assert kept_dest["filters"]["qspThreshold"] == 1000, (
        f"the refused update changed qspThreshold to {kept_dest['filters']['qspThreshold']!r}"
    )

    amp.update_query_logging_configuration(
        workspaceId=workspace_id,
        destinations=[{"cloudWatchLogs": {"logGroupArn": second_arn}, "filters": {"qspThreshold": 500}}],
    )
    moved = _poll(
        config,
        lambda c: c["status"]["statusCode"] == "ACTIVE"
        and c["destinations"][0]["cloudWatchLogs"]["logGroupArn"] == second_arn,
        cap_s=180,
    )
    assert moved["destinations"][0]["filters"]["qspThreshold"] == 500, (
        f"after the accepted update qspThreshold is {moved['destinations'][0]['filters']!r}"
    )
    assert len(moved["destinations"]) == 1, (
        f"the configuration holds {len(moved['destinations'])} destinations after the update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
