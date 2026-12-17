"""schedule-on-project-arn-starts-build-with-input-overrides."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-on-project-arn-starts-build-with-input-overrides"
GROUP = "templated-target"
SERVICES = ["codebuild", "scheduler"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_FIRE_AFTER_S = 60
_TERMINAL = {"SUCCEEDED", "FAILED", "FAULT", "STOPPED", "TIMED_OUT"}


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


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _role(ctx, iam, name: str, principal: str, statements: list) -> str:
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="scoped",
                            PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                       "Statement": statements}))
    return arn


def _project(ctx, cb, name: str, role_arn: str) -> str:
    """A source-less project whose build succeeds only when RUN_MARK equals EXPECTED_MARK."""
    buildspec = (
        "version: 0.2\n"
        "phases:\n"
        "  build:\n"
        "    commands:\n"
        '      - test "$RUN_MARK" = "$EXPECTED_MARK"\n'
        '      - echo "mark matched"\n'
    )
    delay = 2.0
    for attempt in range(10):
        try:
            arn = cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": buildspec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False,
                             "environmentVariables": [
                                 {"name": "RUN_MARK", "value": "project-default",
                                  "type": "PLAINTEXT"}]},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                timeoutInMinutes=5,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["project"]["arn"]
            break
        except ClientError as exc:
            # A just-created service role is not yet assumable by CodeBuild.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    return arn


def _finish_and_delete_builds(cb, project: str, budget_s: float) -> None:
    """Wait for every build of ``project`` to end, then delete them."""
    deadline = time.monotonic() + budget_s
    while True:
        ids = cb.list_builds_for_project(projectName=project).get("ids", [])
        if not ids:
            return
        builds = cb.batch_get_builds(ids=ids)["builds"]
        if all(b.get("buildComplete") for b in builds):
            cb.batch_delete_builds(ids=ids)
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"builds still running after {budget_s}s: {ids!r}")
        time.sleep(2)


def _await_build(ctx, cb, project: str, cap_s: float) -> dict:
    """The first build of ``project`` once it reaches a terminal status."""
    deadline = time.monotonic() + min(cap_s, (ctx.time_left() or 900.0) - 90)
    while True:
        ids = cb.list_builds_for_project(projectName=project).get("ids", [])
        if ids:
            build = cb.batch_get_builds(ids=ids[-1:])["builds"][0]
            if build.get("buildComplete") and build.get("buildStatus") in _TERMINAL:
                return build
        if time.monotonic() > deadline:
            raise AssertionError(f"no finished build of the project within {cap_s}s; ids={ids!r}")
        time.sleep(2)


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:eventing",
    "concern:data-plane",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A schedule whose target is a CodeBuild project ARN starts one build of that project, and
    the target Input reaches StartBuild as its request, overriding the project's variable.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-templated.html
    """
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")
    sch = ctx.client("scheduler")

    project = ctx.unique_name("sim2real-xsvc-cbsch-")[:60]
    build_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-cbsch-b-")[:64],
                       "codebuild.amazonaws.com", [])
    project_arn = _project(ctx, cb, project, build_role)
    ctx.on_cleanup(lambda: _finish_and_delete_builds(cb, project, 240))
    invoker_name = ctx.unique_name("sim2real-xsvc-cbsch-i-")[:64]
    invoker = _role(ctx, iam, invoker_name, "scheduler.amazonaws.com", [
        {"Effect": "Allow", "Action": "codebuild:StartBuild", "Resource": project_arn}])

    mark = ctx.unique_name("mark")
    overrides = {"environmentVariablesOverride": [
        {"name": "RUN_MARK", "value": mark, "type": "PLAINTEXT"},
        {"name": "EXPECTED_MARK", "value": mark, "type": "PLAINTEXT"},
    ]}
    schedule = ctx.unique_name("sim2real-xsvc-cbsch-s-")[:64]
    delay = 2.0
    for attempt in range(10):
        when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            seconds=_FIRE_AFTER_S)
        try:
            sch.create_schedule(
                Name=schedule,
                ScheduleExpression=f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})",
                ScheduleExpressionTimezone="UTC",
                FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": project_arn, "RoleArn": invoker, "Input": json.dumps(overrides),
                        "RetryPolicy": {"MaximumRetryAttempts": 0,
                                        "MaximumEventAgeInSeconds": 300}},
            )
            break
        except ClientError as exc:
            # The execution role may not be assumable yet right after it was created.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=schedule),
                             "ResourceNotFoundException"))

    build = _await_build(ctx, cb, project, 600)
    ids = cb.list_builds_for_project(projectName=project)["ids"]
    assert len(ids) == 1, f"the one-time schedule started {len(ids)} builds, expected 1"
    env = {v["name"]: v["value"] for v in build["environment"]["environmentVariables"]}
    assert env.get("RUN_MARK") == mark and env.get("EXPECTED_MARK") == mark, (
        f"the build ran with variables {env!r}, expected the Input's overrides of RUN_MARK and "
        f"EXPECTED_MARK to the schedule's mark"
    )
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the build ended {build['buildStatus']!r}; its phases: "
        f"{[(p.get('phaseType'), p.get('phaseStatus')) for p in build.get('phases', [])]!r}"
    )
    assert build["projectName"] == project, f"the build belongs to {build['projectName']!r}"
    initiator = build.get("initiator", "")
    assert initiator.split("/")[0] == invoker_name, (
        f"the build's initiator is {initiator!r}, expected the schedule's execution role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
