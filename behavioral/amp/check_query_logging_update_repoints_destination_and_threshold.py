"""query-logging-update-repoints-destination-and-threshold."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-logging-update-repoints-destination-and-threshold"
GROUP = "query-logging"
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


def _remove_query_logging(amp, workspace_id: str) -> None:
    """Delete the query logging configuration and wait until Describe no longer finds it."""
    amp.delete_query_logging_configuration(workspaceId=workspace_id)
    _refused_within(lambda: amp.describe_query_logging_configuration(workspaceId=workspace_id), 180)


def _log_group(ctx, logs, label: str) -> str:
    """Create a tagged log group and return the ':*' ARN that logging destinations take."""
    name = ctx.unique_name(f"sim2real-amp-qlog-{label}-")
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


def _destination(arn: str, threshold: int) -> list:
    return [{"cloudWatchLogs": {"logGroupArn": arn}, "filters": {"qspThreshold": threshold}}]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateQueryLoggingConfiguration moves query logging to a new log group and threshold;
    before a create and after a delete, Update and Describe answer ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/prometheus/latest/APIReference/API_UpdateQueryLoggingConfiguration.html
    """
    amp = ctx.client("amp")
    logs = ctx.client("logs")
    first_arn = _log_group(ctx, logs, "a")
    second_arn = _log_group(ctx, logs, "b")

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-qlog-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _remove_workspace(amp, w),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"ws-[0-9a-f-]+", workspace_id), f"unexpected workspace id {workspace_id!r}"
    _until(lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
           lambda s: s == "ACTIVE", "workspace ACTIVE", 300)

    got = _refused(lambda: amp.describe_query_logging_configuration(workspaceId=workspace_id))
    assert got == _ABSENT, f"Describe before any create answered {got!r}, expected {_ABSENT!r}"
    got = _refused(lambda: amp.update_query_logging_configuration(
        workspaceId=workspace_id, destinations=_destination(first_arn, 100)))
    assert got == _ABSENT, f"Update before any create answered {got!r}, expected {_ABSENT!r}"

    created = amp.create_query_logging_configuration(
        workspaceId=workspace_id, destinations=_destination(first_arn, 100))
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _remove_query_logging(amp, w),
                             "ResourceNotFoundException"))
    assert created["status"]["statusCode"] in ("CREATING", "ACTIVE"), f"create answered {created['status']!r}"

    def describe():
        conf = amp.describe_query_logging_configuration(workspaceId=workspace_id)["queryLoggingConfiguration"]
        if conf["status"]["statusCode"].endswith("_FAILED"):
            raise AssertionError(f"query logging configuration reached {conf['status']!r}")
        return conf

    before = _until(describe, lambda c: c["status"]["statusCode"] == "ACTIVE", "created config ACTIVE", 240)
    assert before["destinations"] == _destination(first_arn, 100), (
        f"created config holds {before['destinations']!r}"
    )

    updated = amp.update_query_logging_configuration(
        workspaceId=workspace_id, destinations=_destination(second_arn, 250))
    assert updated["status"]["statusCode"] in ("UPDATING", "ACTIVE"), f"update answered {updated['status']!r}"
    after = _until(describe, lambda c: c["status"]["statusCode"] == "ACTIVE"
                   and c["destinations"] == _destination(second_arn, 250),
                   "updated destination and threshold ACTIVE", 240)
    assert after["workspace"] == workspace_id, "query logging configuration names another workspace"
    assert after["createdAt"] == before["createdAt"], (
        f"update changed createdAt from {before['createdAt']!r} to {after['createdAt']!r}"
    )

    amp.delete_query_logging_configuration(workspaceId=workspace_id)
    got = _refused_within(lambda: amp.describe_query_logging_configuration(workspaceId=workspace_id), 180)
    assert got == _ABSENT, f"Describe after the delete answered {got!r}, expected {_ABSENT!r}"
    got = _refused(lambda: amp.update_query_logging_configuration(
        workspaceId=workspace_id, destinations=_destination(second_arn, 250)))
    assert got == _ABSENT, f"Update after the delete answered {got!r}, expected {_ABSENT!r}"
    got = _refused(lambda: amp.describe_query_logging_configuration(workspaceId=workspace_id))
    assert got == _ABSENT, f"the refused update brought the configuration back: Describe answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
