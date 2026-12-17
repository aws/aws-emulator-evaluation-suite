"""lambda-compute-build-write-outside-tmp-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'lambda-compute-build-write-outside-tmp-rejected'
GROUP = 'compute'
SERVICES = ['codebuild', 'logs']

_LAMBDA_IMAGE = "aws/codebuild/amazonlinux-x86_64-lambda-standard:python3.12"
_EC2_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}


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


def _buildspec() -> str:
    """Probe one directory outside /tmp and one inside it; both outcomes reach the log."""
    outside = "/opt/probe-$PROBE_TOKEN"
    inside = "/tmp/probe-$PROBE_TOKEN"
    spec = {
        "version": 0.2,
        "phases": {
            "build": {
                "commands": [
                    f'if mkdir {outside} 2>/dev/null; then echo "OUTSIDE-$PROBE_TOKEN=written";'
                    f' else echo "OUTSIDE-$PROBE_TOKEN=refused"; fi',
                    f'if mkdir {inside} 2>/dev/null; then echo "INSIDE-$PROBE_TOKEN=written";'
                    f' else echo "INSIDE-$PROBE_TOKEN=refused"; fi',
                ]
            }
        },
    }
    return json.dumps(spec)


def _role(ctx, iam, log_group_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-cbl-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                       "Resource": [log_group_arn, f"{log_group_arn}:*"]}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="write-own-log-group",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write-own-log-group"),
        "NoSuchEntity"))
    return arn


def _create_project(ctx, cb, name, role_arn, group, env_type, compute, image, token):
    """Create a NO_SOURCE project, retrying while the new role is not yet assumable."""
    kwargs = dict(
        name=name,
        source={"type": "NO_SOURCE", "buildspec": _buildspec()},
        artifacts={"type": "NO_ARTIFACTS"},
        environment={"type": env_type, "computeType": compute, "image": image,
                     "environmentVariables": [{"name": "PROBE_TOKEN", "value": token,
                                               "type": "PLAINTEXT"}]},
        serviceRole=role_arn,
        logsConfig={"cloudWatchLogs": {"status": "ENABLED", "groupName": group}},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    for attempt in range(8):
        try:
            cb.create_project(**kwargs)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))


def _stop_and_wait(cb, build_id: str) -> None:
    """Stop the build if it is still running and wait until it is terminal."""
    deadline = time.monotonic() + 45
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _TERMINAL:
            return
        if build["buildStatus"] == "IN_PROGRESS":
            cb.stop_build(id=build_id)
        if time.monotonic() > deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after its stop")
        time.sleep(2)


def _start(ctx, cb, project: str) -> str:
    build_id = cb.start_build(projectName=project)["build"]["id"]
    assert re.fullmatch(rf"{re.escape(project)}:[0-9a-f-]{{36}}", build_id), (
        f"StartBuild returned id {build_id!r}, expected '<project>:<uuid>'"
    )
    ctx.on_cleanup(lambda bid=build_id: _stop_and_wait(cb, bid))
    return build_id


def _finished(ctx, cb, build_id: str) -> dict:
    left = ctx.time_left()
    cap = 600.0 if left is None else max(5.0, min(600.0, left - 90))
    deadline = time.monotonic() + cap
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _TERMINAL:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(f"build stayed {build['buildStatus']!r} for {cap:.0f}s")
        time.sleep(2)


def _probe_lines(ctx, logs, group: str, stream: str, token: str) -> dict:
    """The OUTSIDE/INSIDE result lines the build wrote to its log stream, polled until both land."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60))
    deadline = time.monotonic() + cap
    pattern = re.compile(rf"^(OUTSIDE|INSIDE)-{re.escape(token)}=(\w+)$")
    while True:
        found: dict = {}
        kwargs = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        try:
            for _ in range(20):
                page = logs.get_log_events(**kwargs)
                for event in page["events"]:
                    m = pattern.match(event["message"].strip())
                    if m:
                        found[m.group(1)] = m.group(2)
                if page.get("nextForwardToken") in (None, kwargs.get("nextToken")):
                    break
                kwargs["nextToken"] = page["nextForwardToken"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if len(found) == 2:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"probe lines in {stream!r} after {cap:.0f}s: {found!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A build on Lambda compute cannot create a directory outside /tmp but can inside it, while
    the same buildspec on EC2 compute writes both; each outcome is read from the build's log stream.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/lambda.html
    """
    cb = ctx.client("codebuild")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    token = ctx.unique_name("t").replace("_", "-").lower()

    group = ctx.unique_name("/sim2real-xsvc/cb-lambda-tmp-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    listed = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
    group_arn = next(g["arn"] for g in listed if g["logGroupName"] == group).removesuffix(":*")
    assert re.fullmatch(rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:"
                        rf"{re.escape(group)}", group_arn), f"log group ARN {group_arn!r}"
    role_arn = _role(ctx, iam, group_arn)

    on_lambda = ctx.unique_name("sim2real-xsvc-cbl-lam-")[:150]
    on_ec2 = ctx.unique_name("sim2real-xsvc-cbl-ec2-")[:150]
    _create_project(ctx, cb, on_lambda, role_arn, group, "LINUX_LAMBDA_CONTAINER",
                    "BUILD_LAMBDA_1GB", _LAMBDA_IMAGE, token)
    _create_project(ctx, cb, on_ec2, role_arn, group, "LINUX_CONTAINER",
                    "BUILD_GENERAL1_SMALL", _EC2_IMAGE, token)

    ec2_id = _start(ctx, cb, on_ec2)
    lambda_id = _start(ctx, cb, on_lambda)

    results = {}
    for label, build_id in (("lambda", lambda_id), ("ec2", ec2_id)):
        build = _finished(ctx, cb, build_id)
        assert build["buildStatus"] == "SUCCEEDED", (
            f"the {label} build ended {build['buildStatus']!r}, expected SUCCEEDED"
        )
        log_ref = build["logs"]
        assert log_ref.get("groupName") == group, (
            f"the {label} build logged to group {log_ref.get('groupName')!r}, expected {group!r}"
        )
        stream = log_ref.get("streamName")
        assert isinstance(stream, str) and stream, (
            f"the {label} build reported log stream {stream!r}, expected a non-empty name"
        )
        results[label] = _probe_lines(ctx, logs, group, stream, token)

    assert results["ec2"] == {"OUTSIDE": "written", "INSIDE": "written"}, (
        f"EC2 compute probe results {results['ec2']!r}, expected both directories written"
    )
    assert results["lambda"]["INSIDE"] == "written", (
        f"Lambda compute could not write under /tmp: {results['lambda']!r}"
    )
    assert results["lambda"]["OUTSIDE"] == "refused", (
        f"Lambda compute wrote outside /tmp: {results['lambda']!r}, expected OUTSIDE refused"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
