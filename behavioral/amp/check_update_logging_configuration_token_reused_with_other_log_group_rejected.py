"""update-logging-configuration-token-reused-with-other-log-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-logging-configuration-token-reused-with-other-log-group-rejected"
GROUP = "logging"
SERVICES = ["amp"]

_MISMATCH = (
    "ConflictException",
    "Arguments on this idempotent request are inconsistent with arguments used in previous request(s).",
)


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
    deadline = time.monotonic() + 180
    while True:
        try:
            amp.describe_logging_configuration(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("logging configuration still described 180s after its delete")
        time.sleep(2)


def _log_group(ctx, logs, label: str) -> str:
    """Create a tagged log group and return the ':*' ARN that logging configurations take."""
    name = ctx.unique_name(f"sim2real-amp-ltok-{label}-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda n=name: logs.delete_log_group(logGroupName=n),
                             "ResourceNotFoundException"))
    found = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
             if g["logGroupName"] == name]
    assert len(found) == 1, f"expected the new log group once, found {len(found)}"
    arn = found[0]["arn"]
    form = rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(name)}:\*"
    assert re.fullmatch(form, arn), f"log group arn has an unexpected form: {arn!r}"
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateLoggingConfiguration client token replayed with its own log group is accepted, but
    reused for another log group it is refused with ConflictException and the target stays put.

    Reference: https://docs.aws.amazon.com/prometheus/latest/APIReference/API_UpdateLoggingConfiguration.html
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")
    first_arn = _log_group(ctx, logs, "a")
    second_arn = _log_group(ctx, logs, "b")
    third_arn = _log_group(ctx, logs, "c")

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-ltok-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _remove_workspace(amp, w),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"ws-[0-9a-f-]+", workspace_id), f"unexpected workspace id {workspace_id!r}"
    _until(lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
           lambda s: s == "ACTIVE", "workspace ACTIVE", 300)

    amp.create_logging_configuration(workspaceId=workspace_id, logGroupArn=first_arn)
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _remove_logging(amp, w),
                             "ResourceNotFoundException"))

    def describe():
        conf = amp.describe_logging_configuration(workspaceId=workspace_id)["loggingConfiguration"]
        if conf["status"]["statusCode"].endswith("_FAILED"):
            raise AssertionError(f"logging configuration reached {conf['status']!r}")
        return conf

    def settled_on(arn: str, what: str):
        return _until(describe, lambda c: c["status"]["statusCode"] == "ACTIVE" and c["logGroupArn"] == arn,
                      what, 240)

    settled_on(first_arn, "created configuration ACTIVE on the first log group")

    token = ctx.unique_name("sim2real-ltok-")
    first = amp.update_logging_configuration(workspaceId=workspace_id, logGroupArn=second_arn, clientToken=token)
    assert first["status"]["statusCode"] in ("UPDATING", "ACTIVE"), f"update answered {first['status']!r}"
    settled_on(second_arn, "update moved logging to the second log group")

    replay = amp.update_logging_configuration(workspaceId=workspace_id, logGroupArn=second_arn, clientToken=token)
    assert replay["status"]["statusCode"] in ("UPDATING", "ACTIVE"), f"replay answered {replay['status']!r}"
    settled_on(second_arn, "replayed update settled on the second log group")

    got = _refused(lambda: amp.update_logging_configuration(
        workspaceId=workspace_id, logGroupArn=third_arn, clientToken=token))
    assert got == _MISMATCH, f"reusing the token for another log group answered {got!r}, expected {_MISMATCH!r}"
    held = describe()
    assert held["status"]["statusCode"] == "ACTIVE", f"the refused update left status {held['status']!r}"
    assert held["logGroupArn"] == second_arn, (
        f"the refused update moved logging to {held['logGroupArn']!r}, expected it to stay on the second group"
    )

    fresh = amp.update_logging_configuration(
        workspaceId=workspace_id, logGroupArn=third_arn, clientToken=ctx.unique_name("sim2real-ltok-"))
    assert fresh["status"]["statusCode"] in ("UPDATING", "ACTIVE"), f"fresh-token update answered {fresh['status']!r}"
    settled_on(third_arn, "a fresh token moved logging to the third log group")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
