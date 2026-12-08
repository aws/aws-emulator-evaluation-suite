"""build-phase-on-failure-continue-runs-post-build-while-abort-skips-it-and-finally-runs-in-both."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-phase-on-failure-continue-runs-post-build-while-abort-skips-it-and-finally-runs-in-both"
GROUP = "buildspec-semantics"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_LABEL = "codebuild-on-failure-finally"
_FAILING = "test -f does-not-exist"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _buildspec(on_failure: str | None) -> str:
    """A build phase whose only command fails, a finally block and a post_build, each echoing a sum."""
    directive = f"    on-failure: {on_failure}\n" if on_failure else ""
    return (
        "version: 0.2\n"
        "phases:\n"
        "  build:\n"
        f"{directive}"
        "    commands:\n"
        f"      - {_FAILING}\n"
        "    finally:\n"
        "      - echo \"cleanup-ran-$((SEED * 7))\"\n"
        "  post_build:\n"
        "    commands:\n"
        "      - echo \"post-build-ran-$((SEED * 11))\"\n"
    )


def _service_role(ctx, iam, log_group_arn: str) -> str:
    """A role CodeBuild may assume that writes log streams into the check's own group only."""
    name = ctx.unique_name("sim2real-cbof-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Role"]["Arn"]

    def drop() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="own-log-group")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="own-log-group", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": [log_group_arn, f"{log_group_arn}:log-stream:*"]}]}))
    return arn


def _make_project(ctx, cb, name: str, role_arn: str, log_group: str) -> None:
    """CreateProject, retried while the new role's trust is still propagating to CodeBuild."""
    args = dict(
        name=name,
        source={"type": "NO_SOURCE", "buildspec": _buildspec(None)},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                     "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        serviceRole=role_arn,
        timeoutInMinutes=10,
        logsConfig={"cloudWatchLogs": {"status": "ENABLED", "groupName": log_group},
                    "s3Logs": {"status": "DISABLED"}},
        tags=[{"key": "sim2real", "value": _LABEL}],
    )
    for attempt in range(10):
        try:
            cb.create_project(**args)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "not authorized" not in err.get("Message", "") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))


def _stop(cb, build_id: str) -> None:
    found = cb.batch_get_builds(ids=[build_id])["builds"]
    if found and not found[0]["buildComplete"]:
        cb.stop_build(id=build_id)


def _deadline(ctx) -> float:
    left = ctx.time_left()
    return time.monotonic() + (max(30.0, left - 60.0) if left is not None else 600.0)


def _until_complete(ctx, cb, ids: list[str]) -> dict:
    """Every build by id once all report buildComplete, bounded by the check's own budget."""
    deadline = _deadline(ctx)
    while True:
        builds = {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}
        assert set(builds) == set(ids), f"BatchGetBuilds returned {len(builds)} of {len(ids)} builds"
        if all(b["buildComplete"] for b in builds.values()):
            return builds
        if time.monotonic() > deadline:
            raise AssertionError(
                f"builds still running: {[(b['buildStatus'], b['currentPhase']) for b in builds.values()]!r}"
            )
        time.sleep(2)


def _log_text(logs, group: str, stream: str) -> str:
    """Every message in one log stream, read from its head to the end of the stream."""
    lines, token = [], None
    while True:
        kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.get_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return ""
            raise
        lines.extend(e["message"] for e in page["events"])
        if page["nextForwardToken"] == token:
            return "".join(lines)
        token = page["nextForwardToken"]


def _log_with(ctx, logs, group: str, stream: str, needle: str) -> str:
    """The stream's text once it holds ``needle``; delivery to CloudWatch Logs is asynchronous."""
    deadline = _deadline(ctx)
    while True:
        text = _log_text(logs, group, stream)
        if needle in text:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"log stream never showed {needle!r}; its tail is {text[-300:]!r}")
        time.sleep(2)


def _phases(build: dict) -> list[tuple]:
    return [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]


def _build_context(build: dict) -> list[tuple]:
    phase = next(p for p in build["phases"] if p.get("phaseType") == "BUILD")
    return [(c.get("statusCode"), c.get("message")) for c in phase.get("contexts", [])]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A failing build command fails the build every way; on-failure CONTINUE, like no directive, still
    runs post_build and upload, ABORT ends the build without them, and the finally block always runs.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    seed = secrets.randbelow(900) + 100
    cleanup_mark = f"cleanup-ran-{seed * 7}"
    post_mark = f"post-build-ran-{seed * 11}"

    group = ctx.unique_name("sim2real-cbof-logs-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": _LABEL})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{group}"

    role_arn = _service_role(ctx, iam, group_arn)
    project = ctx.unique_name("sim2real-cbof-proj-")
    _make_project(ctx, cb, project, role_arn, group)

    env = [{"name": "SEED", "value": str(seed), "type": "PLAINTEXT"}]
    ids = {}
    for arm, directive in (("CONTINUE", "CONTINUE"), ("ABORT", "ABORT"), ("default", None)):
        bid = cb.start_build(projectName=project, buildspecOverride=_buildspec(directive),
                             environmentVariablesOverride=env)["build"]["id"]
        ctx.on_cleanup(_teardown(lambda b=bid: _stop(cb, b), "ResourceNotFoundException"))
        assert re.fullmatch(re.escape(project) + ":" + _UUID, bid), (
            f"the {arm} build id {bid!r} is not <project>:<uuid> for project {project!r}"
        )
        ids[arm] = bid

    builds = _until_complete(ctx, cb, list(ids.values()))
    cont, abort, default = builds[ids["CONTINUE"]], builds[ids["ABORT"]], builds[ids["default"]]

    for arm, build in (("CONTINUE", cont), ("ABORT", abort), ("default", default)):
        assert build["buildStatus"] == "FAILED", f"the {arm} build ended {build['buildStatus']!r}: {_phases(build)!r}"
        got = _build_context(build)
        assert got == [("COMMAND_EXECUTION_ERROR",
                        f"Error while executing command: {_FAILING}. Reason: exit status 1")], (
            f"the {arm} build's BUILD phase reports contexts {got!r}"
        )

    ok = "SUCCEEDED"
    head = [("SUBMITTED", ok), ("QUEUED", ok), ("PROVISIONING", ok), ("DOWNLOAD_SOURCE", ok),
            ("INSTALL", ok), ("PRE_BUILD", ok), ("BUILD", "FAILED")]
    went_on = head + [("POST_BUILD", ok), ("UPLOAD_ARTIFACTS", ok), ("FINALIZING", ok), ("COMPLETED", None)]
    stopped = head + [("FINALIZING", ok), ("COMPLETED", None)]
    assert _phases(cont) == went_on, f"with on-failure CONTINUE the phases ran as {_phases(cont)!r}"
    assert _phases(default) == went_on, f"with no on-failure the phases ran as {_phases(default)!r}"
    assert _phases(abort) == stopped, f"with on-failure ABORT the phases ran as {_phases(abort)!r}"

    reason = f"Error while executing command: {_FAILING}. Reason: exit status 1"
    for arm, build, last in (("CONTINUE", cont, post_mark), ("default", default, post_mark),
                             ("ABORT", abort, reason)):
        stream = build["logs"]["streamName"]
        assert stream == build["id"].split(":", 1)[1], (
            f"the {arm} build logs to stream {stream!r}, not the uuid of its build id"
        )
        text = _log_with(ctx, logs, group, stream, last)
        ran = text.find(f"Running command {_FAILING}")
        assert ran >= 0, f"the {arm} build's log never shows the failing command: {text[-300:]!r}"
        assert text.find(cleanup_mark, ran) > ran, (
            f"the {arm} build's log has no {cleanup_mark!r} after the failing command: {text[ran:ran + 300]!r}"
        )
        expect_post = build is not abort
        assert (post_mark in text) is expect_post, (
            f"the {arm} build's log {'lacks' if expect_post else 'holds'} the post_build output "
            f"{post_mark!r}: {text[-300:]!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
