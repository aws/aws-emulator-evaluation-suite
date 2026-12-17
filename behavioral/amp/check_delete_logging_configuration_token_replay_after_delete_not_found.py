"""delete-logging-configuration-token-replay-after-delete-not-found."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-logging-configuration-token-replay-after-delete-not-found"
GROUP = "logging"
SERVICES = ["amp"]

_ABSENT = ("ResourceNotFoundException", "Workspace logging configuration not found.")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """(code, message) of the error ``call()`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _refused_within(call, budget_s: float):
    """Retry ``call()`` while it still succeeds, until it is refused; then (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"the call still succeeded {budget_s:.0f}s after the delete")
        time.sleep(2)


def _until(read, ok, what: str, budget_s: float):
    """Poll ``read()`` until ``ok(value)``; raise with the last value when the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _remove_workspace(amp, workspace_id: str) -> None:
    """Delete the workspace, then wait until DescribeWorkspace no longer finds it."""
    amp.delete_workspace(workspaceId=workspace_id)
    deadline = time.monotonic() + 300
    while True:
        try:
            amp.describe_workspace(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("workspace still listed 300s after its delete")
        time.sleep(2)


def _remove_logging(amp, workspace_id: str) -> None:
    """Delete the logging configuration, then wait until Describe no longer finds it."""
    amp.delete_logging_configuration(workspaceId=workspace_id)
    _refused_within(lambda: amp.describe_logging_configuration(workspaceId=workspace_id), 180)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteLoggingConfiguration has taken effect, the same delete replayed with its client
    token is refused with ResourceNotFoundException, and a new configuration can be created.

    Reference: https://docs.aws.amazon.com/prometheus/latest/APIReference/API_DeleteLoggingConfiguration.html
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")

    group = ctx.unique_name("sim2real-amp-ldel-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    found = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
             if g["logGroupName"] == group]
    assert len(found) == 1, f"expected the new log group once, found {len(found)}"
    group_arn = found[0]["arn"]
    form = rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(group)}:\*"
    assert re.fullmatch(form, group_arn), f"log group arn has an unexpected form: {group_arn!r}"

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-ldel-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _remove_workspace(amp, w),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"ws-[0-9a-f-]+", workspace_id), f"unexpected workspace id {workspace_id!r}"
    _until(lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
           lambda s: s == "ACTIVE", "workspace ACTIVE", 300)

    def describe():
        conf = amp.describe_logging_configuration(workspaceId=workspace_id)["loggingConfiguration"]
        if conf["status"]["statusCode"].endswith("_FAILED"):
            raise AssertionError(f"logging configuration reached {conf['status']!r}")
        return conf

    amp.create_logging_configuration(workspaceId=workspace_id, logGroupArn=group_arn)
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _remove_logging(amp, w),
                             "ResourceNotFoundException"))
    live = _until(describe, lambda c: c["status"]["statusCode"] == "ACTIVE", "configuration ACTIVE", 240)
    assert live["logGroupArn"] == group_arn, f"configuration names {live['logGroupArn']!r}"

    token = ctx.unique_name("sim2real-ldel-")
    amp.delete_logging_configuration(workspaceId=workspace_id, clientToken=token)
    got = _refused_within(lambda: amp.describe_logging_configuration(workspaceId=workspace_id), 180)
    assert got == _ABSENT, f"Describe after the delete answered {got!r}, expected {_ABSENT!r}"

    got = _refused(lambda: amp.delete_logging_configuration(workspaceId=workspace_id, clientToken=token))
    assert got == _ABSENT, f"the delete replayed with its token answered {got!r}, expected {_ABSENT!r}"
    got = _refused(lambda: amp.describe_logging_configuration(workspaceId=workspace_id))
    assert got == _ABSENT, f"after the replay Describe answered {got!r}, expected {_ABSENT!r}"

    again = amp.create_logging_configuration(workspaceId=workspace_id, logGroupArn=group_arn)
    assert again["status"]["statusCode"] in ("CREATING", "ACTIVE"), f"re-create answered {again['status']!r}"
    back = _until(describe, lambda c: c["status"]["statusCode"] == "ACTIVE", "re-created configuration ACTIVE", 240)
    assert back["logGroupArn"] == group_arn, f"re-created configuration names {back['logGroupArn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
