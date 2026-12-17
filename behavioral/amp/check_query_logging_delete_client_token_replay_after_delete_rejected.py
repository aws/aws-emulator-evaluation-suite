"""query-logging-delete-client-token-replay-after-delete-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-logging-delete-client-token-replay-after-delete-rejected"
GROUP = "idempotency"
SERVICES = ["amp"]

_WORKSPACE_ID = re.compile(r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

_GONE = "Workspace logging configuration not found."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settle(read, done, *, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"no terminal value within {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _remove_workspace(amp, workspace_id: str) -> None:
    """Delete the workspace and wait until a read no longer finds it."""
    _teardown(lambda: amp.delete_workspace(workspaceId=workspace_id), "ResourceNotFoundException")()
    deadline = time.monotonic() + 240
    while True:
        try:
            amp.describe_workspace(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace {workspace_id!r} still readable 240s after its delete")
        time.sleep(2)


def _config_state(amp, workspace_id: str):
    """The configuration's status code, or the (code, message) of the read's refusal."""
    try:
        return amp.describe_query_logging_configuration(
            workspaceId=workspace_id)["queryLoggingConfiguration"]["status"]["statusCode"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Resending a DeleteQueryLoggingConfiguration with the clientToken of the delete that already
    removed it is refused with ResourceNotFoundException, and the configuration stays gone.
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/amp-qlreplay-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    group_arn = next(
        g["arn"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if g["logGroupName"] == group
    )
    group_arn_shape = re.compile(
        rf"arn:aws[-a-z]*:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}:\*"
    )
    assert group_arn_shape.fullmatch(group_arn), (
        "DescribeLogGroups answered an arn not of the form "
        "arn:<partition>:logs:<region>:<account>:log-group:<name>:*"
    )

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-qltok-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(lambda: _remove_workspace(amp, workspace_id))
    assert _WORKSPACE_ID.fullmatch(workspace_id), (
        f"CreateWorkspace answered a {len(workspace_id)}-character id that is not ws-<uuid>"
    )
    _settle(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda s: s == "ACTIVE",
    )

    amp.create_query_logging_configuration(
        workspaceId=workspace_id,
        destinations=[{"cloudWatchLogs": {"logGroupArn": group_arn}, "filters": {"qspThreshold": 250}}],
    )
    ctx.on_cleanup(_teardown(
        lambda: amp.delete_query_logging_configuration(workspaceId=workspace_id), "ResourceNotFoundException"))
    state = _settle(lambda: _config_state(amp, workspace_id), lambda s: s == "ACTIVE")
    assert state == "ACTIVE", f"the query logging configuration settled at {state!r}"

    # Positive control: the first delete under the token succeeds and removes the configuration.
    token = ctx.unique_name("qltok-")
    amp.delete_query_logging_configuration(workspaceId=workspace_id, clientToken=token)
    gone = _settle(lambda: _config_state(amp, workspace_id), lambda s: not isinstance(s, str))
    assert gone == ("ResourceNotFoundException", _GONE), f"after the delete the read answered {gone!r}"

    # The identical delete again, same token: not answered as the earlier success.
    got = _refusal(lambda: amp.delete_query_logging_configuration(workspaceId=workspace_id, clientToken=token))
    assert got == ("ResourceNotFoundException", _GONE), got

    still = _config_state(amp, workspace_id)
    assert still == ("ResourceNotFoundException", _GONE), f"after the replay the read answered {still!r}"
    workspace = amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"]
    assert workspace == "ACTIVE", f"the replayed delete left the workspace {workspace!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
