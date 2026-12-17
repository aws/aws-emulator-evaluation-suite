"""codebuild-update-project-with-51-tags-rejected-and-logs-keep-the-old-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-update-project-with-51-tags-rejected-and-logs-keep-the-old-group"
GROUP = "project-tags"
SERVICES = ["codebuild", "logs"]

_TAG = "codebuild-tag-limit"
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


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _log_group(ctx, logs) -> str:
    name = ctx.unique_name("sim2real-xsvc-cb-tags-")
    logs.create_log_group(logGroupName=name, tags={"sim2real": _TAG})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.put_retention_policy(logGroupName=name, retentionInDays=1)
    return name


def _build_role(ctx, group_arns: list[str]) -> str:
    """A CodeBuild service role that may write log events into the given groups only."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cb-tags-")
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
    name = ctx.unique_name("sim2real-xsvc-cb-tags-")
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
    names = set()
    for page in logs.get_paginator("describe_log_streams").paginate(logGroupName=group):
        names.update(s["logStreamName"] for s in page["logStreams"])
    return names


def _project(cb, name: str) -> dict:
    return cb.batch_get_projects(names=[name])["projects"][0]


def _tag_set(project: dict) -> set[tuple[str, str]]:
    return {(t["key"], t["value"]) for t in project.get("tags", [])}


def _tag_list(count: int) -> list[dict]:
    """``count`` tags, the project's own sim2real tag among them."""
    extra = [{"key": f"limit-{i:02d}", "value": "x"} for i in range(count - 1)]
    return [{"key": "sim2real", "value": _TAG}, *extra]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateProject carrying 51 tags is refused whole: its log-group change is not applied, so a
    build still logs to the old group. The same update with 50 tags applies, and builds log to the
    new group.
    """
    cb = ctx.client("codebuild")
    logs = ctx.client("logs")

    first, second = _log_group(ctx, logs), _log_group(ctx, logs)
    arn_of = {g: f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{g}" for g in (first, second)}
    project = _create_project(ctx, cb, _build_role(ctx, list(arn_of.values())), first)
    before = _project(cb, project)

    got = _error(lambda: cb.update_project(
        name=project, tags=_tag_list(51), logsConfig=_logs_to(second)))
    assert got == ("InvalidInputException", "Too many tags provided."), (
        f"51 tags on UpdateProject must be refused as too many, got {got!r}"
    )
    after = _project(cb, project)
    assert _tag_set(after) == _tag_set(before), (
        f"a refused update changed the tags from {len(before.get('tags', []))} to "
        f"{len(after.get('tags', []))}"
    )
    assert after["logsConfig"]["cloudWatchLogs"].get("groupName") == first, (
        "a refused update must not move the project's logs to the new group, logsConfig is now "
        f"{after['logsConfig']!r}"
    )

    old_marker = ctx.unique_name("sim2real-old-group-")
    old_build = _run_build(ctx, cb, project, old_marker)
    assert old_build["buildStatus"] == "SUCCEEDED", (
        f"the build after the refusal was {old_build['buildStatus']!r}"
    )
    assert old_build["logs"].get("groupName") == first, (
        f"the build after the refusal must log to the original group, it reported "
        f"{old_build['logs'].get('groupName')!r}"
    )
    _await_marker(ctx, logs, first, old_build["logs"]["streamName"], old_marker)

    fifty = _tag_list(50)
    updated = cb.update_project(name=project, tags=fifty, logsConfig=_logs_to(second))["project"]
    assert _tag_set(updated) == _tag_set({"tags": fifty}), (
        f"UpdateProject with 50 tags must store exactly those 50, it returned "
        f"{len(updated.get('tags', []))}"
    )
    read = _project(cb, project)
    assert (len(read.get("tags", [])), read["logsConfig"]["cloudWatchLogs"].get("groupName")) == (
        50, second), (
        f"after the accepted update the project must hold 50 tags and log to the new group, read "
        f"{len(read.get('tags', []))} tags and {read['logsConfig']!r}"
    )

    new_marker = ctx.unique_name("sim2real-new-group-")
    new_build = _run_build(ctx, cb, project, new_marker)
    assert new_build["buildStatus"] == "SUCCEEDED", (
        f"the build after the accepted update was {new_build['buildStatus']!r}"
    )
    new_stream = new_build["logs"]["streamName"]
    assert new_build["logs"].get("groupName") == second, (
        f"the build after the accepted update must log to the new group, it reported "
        f"{new_build['logs'].get('groupName')!r}"
    )
    _await_marker(ctx, logs, second, new_stream, new_marker)
    assert new_stream not in _streams(logs, first), (
        "the build after the accepted update also wrote a stream into the original group"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
