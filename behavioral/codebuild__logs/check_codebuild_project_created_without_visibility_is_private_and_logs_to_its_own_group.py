"""codebuild-project-created-without-visibility-is-private-and-logs-to-its-own-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-project-created-without-visibility-is-private-and-logs-to-its-own-group"
GROUP = "project-visibility"
SERVICES = ["codebuild", "logs"]

_TAG = "codebuild-visibility-default"
_IMAGE = "aws/codebuild/standard:7.0"
_BUILD_WAIT_S = 300.0
_LOG_WAIT_S = 180.0
_SPEC = (
    "version: 0.2\n"
    "phases:\n"
    "  build:\n"
    "    commands:\n"
    '      - echo "$LOG_MARKER"\n'
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 30.0))




def _log_group(ctx, logs) -> str:
    name = ctx.unique_name("sim2real-xsvc-cb-vis-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": _TAG})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.put_retention_policy(logGroupName=name, retentionInDays=1)
    return name


def _build_role(ctx, group_arns: list[str]) -> str:
    """A CodeBuild service role that may write log events into the given groups only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cb-vis-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    resources = [r for g in group_arns for r in (g, f"{g}:*")]
    iam.put_role_policy(RoleName=name, PolicyName="write-build-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": resources}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-build-logs"),
        "NoSuchEntity"))
    return arn


def _logs_to(group: str) -> dict:
    return {"cloudWatchLogs": {"status": "ENABLED", "groupName": group},
            "s3Logs": {"status": "DISABLED"}}


def _create_project(ctx, cb, role_arn: str, group: str) -> str:
    """A NO_SOURCE project; CreateProject is retried while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-xsvc-cb-vis-")
    args = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _SPEC},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 5,
        "logsConfig": _logs_to(group),
        "tags": [{"key": "sim2real", "value": _TAG}],
    }
    for attempt in range(10):
        try:
            cb.create_project(**args)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    return name


def _stop_if_running(cb, build_id: str) -> None:
    build = cb.batch_get_builds(ids=[build_id])["builds"]
    if build and not build[0]["buildComplete"]:
        cb.stop_build(id=build_id)


def _run_build(ctx, cb, project: str, marker: str) -> dict:
    """Start one build echoing ``marker`` and poll it to completion."""
    build_id = cb.start_build(projectName=project, environmentVariablesOverride=[
        {"name": "LOG_MARKER", "value": marker, "type": "PLAINTEXT"}])["build"]["id"]
    ctx.on_cleanup(lambda b=build_id: _stop_if_running(cb, b))
    deadline = time.monotonic() + _budget_s(ctx, _BUILD_WAIT_S)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() >= deadline:
            raise AssertionError(f"build never completed; last status {build['buildStatus']!r}")
        time.sleep(2)


def _stream_messages(logs, group: str, stream: str) -> list[str]:
    messages, token = [], None
    while True:
        kwargs = {"logGroupName": group, "logStreamNames": [stream], "startFromHead": True}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return messages
            raise
        messages.extend(e["message"] for e in page.get("events", []))
        token = page.get("nextToken")
        if not token:
            return messages


def _await_marker(ctx, logs, group: str, stream: str, marker: str) -> list[str]:
    """Poll the stream until ``marker`` arrives; raise quoting what did arrive."""
    deadline = time.monotonic() + _budget_s(ctx, _LOG_WAIT_S)
    while True:
        messages = _stream_messages(logs, group, stream)
        if any(marker in m for m in messages):
            return messages
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"the build's marker never reached its stream in the expected group; "
                f"{len(messages)} event(s) arrived: {messages[-6:]!r}")
        time.sleep(2)




def _streams(logs, group: str) -> set[str]:
    """Every stream name the group holds."""
    found = set()
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        found.update(stream["logStreamName"] for stream in page["logStreams"])
    return found


def _project(cb, name: str) -> dict:
    return cb.batch_get_projects(names=[name])["projects"][0]



@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A project created without projectVisibility is PRIVATE, stays PRIVATE across an update
    that moves its logs, and each build logs only to the group configured when it ran.
    """
    cb = ctx.client("codebuild")
    logs = ctx.client("logs")

    first, second = _log_group(ctx, logs), _log_group(ctx, logs)
    arns = [f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{g}" for g in (first, second)]
    project = _create_project(ctx, cb, _build_role(ctx, arns), first)

    created = _project(cb, project)
    assert created.get("projectVisibility") == "PRIVATE", (
        f"a project created without projectVisibility must read PRIVATE, read "
        f"{created.get('projectVisibility')!r}"
    )

    first_marker = ctx.unique_name("sim2real-vis-first-")
    first_build = _run_build(ctx, cb, project, first_marker)
    assert (first_build["buildStatus"], first_build["logs"].get("groupName")) == (
        "SUCCEEDED", first), (
        f"the private project's build must succeed and log to its group, it was "
        f"{first_build['buildStatus']!r} logging to {first_build['logs'].get('groupName')!r}"
    )
    _await_marker(ctx, logs, first, first_build["logs"]["streamName"], first_marker)

    moved = cb.update_project(name=project, logsConfig=_logs_to(second))["project"]
    assert moved.get("projectVisibility") == "PRIVATE", (
        f"an update that omits projectVisibility must keep it PRIVATE, it returned "
        f"{moved.get('projectVisibility')!r}"
    )
    read = _project(cb, project)
    assert (read.get("projectVisibility"),
            read["logsConfig"]["cloudWatchLogs"].get("groupName")) == ("PRIVATE", second), (
        f"after the update the project must be PRIVATE and log to the new group, read "
        f"{read.get('projectVisibility')!r}, {read['logsConfig']!r}"
    )

    second_marker = ctx.unique_name("sim2real-vis-second-")
    second_build = _run_build(ctx, cb, project, second_marker)
    assert (second_build["buildStatus"], second_build["logs"].get("groupName")) == (
        "SUCCEEDED", second), (
        f"the build after the update must succeed and log to the new group, it was "
        f"{second_build['buildStatus']!r} logging to {second_build['logs'].get('groupName')!r}"
    )
    first_stream, second_stream = (b["logs"]["streamName"] for b in (first_build, second_build))
    _await_marker(ctx, logs, second, second_stream, second_marker)
    in_first, in_second = _streams(logs, first), _streams(logs, second)
    assert (first_stream in in_first, second_stream in in_first) == (True, False), (
        f"the original group must hold the first build's stream and not the second's, it held "
        f"first={first_stream in in_first!r} second={second_stream in in_first!r} "
        f"among {len(in_first)} stream(s)"
    )
    assert (second_stream in in_second, first_stream in in_second) == (True, False), (
        f"the new group must hold the second build's stream and not the first's, it held "
        f"second={second_stream in in_second!r} first={first_stream in in_second!r} "
        f"among {len(in_second)} stream(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
