"""codebuild-default-log-group-stream-logs-each-phase-with-container-runner-lines."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

_SCENARIO = "codebuild-phase-log"
_IMAGE = "aws/codebuild/standard:7.0"


def _delete_role(iam, role_name):
    """Delete an IAM role after its inline policies, tolerating NoSuchEntity."""
    try:
        for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            try:
                iam.delete_role_policy(RoleName=role_name, PolicyName=pname)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_role(ctx):
    """Mint a CodeBuild-assumable role with no permissions yet. Returns
    (role_name, role_arn, account_id) - the account id comes off the role's own ARN."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-behav-role-codebuild-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codebuild.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Path="/sim2real/",
        Tags=[{"Key": "sim2real", "Value": _SCENARIO}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    return role_name, arn, arn.split(":")[4]


def _put_policy(ctx, role_name, statements):
    ctx.client("iam").put_role_policy(
        RoleName=role_name,
        PolicyName="codebuild-inline",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    # IAM propagation has no condition to poll; _create_project retries through it.


def _create_project(cb, ctx, name, role_arn, buildspec, **over):
    """CreateProject on NO_SOURCE + an inline buildspec, retrying through IAM trust-policy
    propagation; registers teardown immediately on success. Returns the project dict."""
    args = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": buildspec},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "cache": {"type": "NO_CACHE"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 5,
        "tags": [{"key": "sim2real", "value": _SCENARIO}],
    }
    args.update(over)
    deadline = time.monotonic() + 120
    while True:
        try:
            proj = cb.create_project(**args)["project"]
            break
        except ClientError as exc:
            err = exc.response.get("Error", {})
            msg = (err.get("Message") or "").lower()
            transient_role = err.get("Code") == "InvalidInputException" and (
                "assume" in msg or "not authorized" in msg)
            if transient_role and time.monotonic() < deadline:
                time.sleep(2)
                continue
            raise
    ctx.on_cleanup(lambda: cb.delete_project(name=proj["name"]))
    return proj


def _stop(cb, build_id):
    """Stop the build; one already gone or finished is done, any other refusal raises."""
    try:
        cb.stop_build(id=build_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        builds = cb.batch_get_builds(ids=[build_id])["builds"]
        if builds and builds[0]["buildStatus"] != "IN_PROGRESS":
            return
        raise


def _start_build_with_stop_registered(cb, ctx, **kwargs):
    """Register the StopBuild cleanup BEFORE issuing StartBuild, so a build that starts and
    then trips an assertion still gets stopped instead of billing its whole timeout."""
    holder = {"id": None}
    ctx.on_cleanup(lambda: holder["id"] and _stop(cb, holder["id"]))
    resp = cb.start_build(**kwargs)
    holder["id"] = resp["build"]["id"]
    return resp["build"]


def _poll_build_terminal(cb, build_id, *, timeout_s, interval_s=3.0):
    """Poll BatchGetBuilds until buildComplete, bounded by a deadline. Returns the terminal
    Build dict, or None if the deadline passed while it was still running."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = cb.batch_get_builds(ids=[build_id])
        builds = got.get("builds", [])
        assert builds, f"BatchGetBuilds lost build {build_id!r}: {got!r}"
        last = builds[0]
        if last.get("buildComplete") is True:
            return last
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


def _phases(build):
    return [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]


def _delivered_messages(logs, group, stream):
    """Every event message in one stream, in delivery order, paginated."""
    messages = []
    token = None
    while True:
        kwargs = {"logGroupName": group, "logStreamNames": [stream],
                  "startFromHead": True}
        if token:
            kwargs["nextToken"] = token
        page = logs.filter_log_events(**kwargs)
        messages.extend(e["message"] for e in page.get("events", []))
        token = page.get("nextToken")
        if not token:
            return messages


def _poll_for_markers(logs, group, stream, markers, *, timeout_s):
    """Poll the delivered events until every marker has arrived, bounded. Returns the last
    listing so the caller can quote what really arrived."""
    deadline = time.monotonic() + timeout_s
    while True:
        messages = _delivered_messages(logs, group, stream)
        blob = "\n".join(messages)
        if all(m in blob for m in markers):
            return messages
        if time.monotonic() >= deadline:
            return messages
        time.sleep(2)



_RUNNER_LINE = re.compile(r"^\[Container\] \d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}\.\d{6} (.*)\n$")


def _default_group_project(ctx, cb, logs, buildspec):
    """A NO_SOURCE project with no logsConfig, so CodeBuild logs to /aws/codebuild/<project>;
    the role may write only that group, which teardown deletes."""
    role_name, role_arn, account = _create_role(ctx)
    name = ctx.unique_name("sim2real-behav-proj-phase-")
    group = f"/aws/codebuild/{name}"
    group_arn = f"arn:aws:logs:{ctx.region}:{account}:log-group:{group}"
    _put_policy(ctx, role_name, [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": [group_arn, f"{group_arn}:*"]},
    ])

    def drop_group() -> None:
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(drop_group)
    _create_project(cb, ctx, name, role_arn, buildspec)
    return name, group


def _build_log(ctx, cb, logs, name, group, *, timeout_s=300):
    """Run one build of the project and return (build, its stream's events). The stream is the
    build id's suffix; events are read until the POST_BUILD result line has arrived."""
    started = _start_build_with_stop_registered(cb, ctx, projectName=name)
    build = _poll_build_terminal(cb, started["id"], timeout_s=timeout_s)
    assert build is not None, f"build {started['id']!r} never reported buildComplete"
    stream = build["id"].split(":")[-1]
    reported = build.get("logs") or {}
    assert (reported.get("groupName"), reported.get("streamName")) == (group, stream), (
        f"the build reported logs {reported!r}, expected group {group!r} stream {stream!r}"
    )
    events = _poll_for_markers(logs, group, stream, ("Phase complete: POST_BUILD",), timeout_s=180)
    return build, events


def _runner_lines(events):
    """The text after the `[Container] <date> <time>` prefix of every runner line, in order."""
    return [m.group(1) for m in map(_RUNNER_LINE.match, events) if m]


def _assert_in_order(lines, expected, events):
    """Every expected line appears, in this order, among the given lines."""
    at = 0
    for want in expected:
        try:
            at = lines.index(want, at) + 1
        except ValueError:
            raise AssertionError(
                f"{want!r} missing or out of order in the build log; runner lines: {lines!r}; "
                f"events: {events[-40:]!r}"
            ) from None

# ===== check =====

CHECK = "codebuild-default-log-group-stream-logs-each-phase-with-container-runner-lines"
GROUP = "logging"
SERVICES = ["codebuild", "logs"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With no logsConfig a build logs to /aws/codebuild/<project> in a stream named by the build
    id: each phase is entered and completed with its state and context in `[Container]
    <timestamp>` runner lines, and the command's output is a line of its own without the prefix.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/view-build-details.html#view-build-phases
    """
    cb = ctx.client("codebuild")
    logs = ctx.client("logs")
    marker = ctx.unique_name("sim2real-build-out-")
    buildspec = (
        "version: 0.2\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        f"      - echo {marker}\n"
    )
    name, group = _default_group_project(ctx, cb, logs, buildspec)
    build, events = _build_log(ctx, cb, logs, name, group)
    assert build["buildStatus"] == "SUCCEEDED", f"build {build['buildStatus']!r}: {_phases(build)!r}"

    lines = _runner_lines(events)
    unprefixed = [e for e in events if not _RUNNER_LINE.match(e)]
    assert f"{marker}\n" in unprefixed, (
        f"the command's output {marker!r} is not a line of its own without the runner prefix: "
        f"{unprefixed!r}"
    )
    done = "Phase context status code:  Message: "
    _assert_in_order(lines, [
        "Phase is DOWNLOAD_SOURCE",
        "Phase complete: DOWNLOAD_SOURCE State: SUCCEEDED", done,
        "Entering phase INSTALL",
        "Phase complete: INSTALL State: SUCCEEDED", done,
        "Entering phase PRE_BUILD",
        "Phase complete: PRE_BUILD State: SUCCEEDED", done,
        "Entering phase BUILD",
        f"Running command echo {marker}",
        "Phase complete: BUILD State: SUCCEEDED", done,
        "Entering phase POST_BUILD",
        "Phase complete: POST_BUILD State: SUCCEEDED", done,
    ], events)
    assert f"Running command echo {marker}" in lines[lines.index("Entering phase BUILD"):
                                                     lines.index("Phase complete: BUILD State: SUCCEEDED")], (
        f"the build command ran outside the BUILD phase: {lines!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
