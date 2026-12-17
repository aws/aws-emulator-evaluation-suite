"""schedule-role-scoped-to-other-project-start-build-denied."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-role-scoped-to-other-project-start-build-denied"
GROUP = "templated-target"
SERVICES = ["codebuild", "scheduler"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_FIRE_AFTER_S = 60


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
    """A source-less project whose build only echoes the RUN_MARK it was started with."""
    buildspec = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo \"$RUN_MARK\"\n"
    delay = 2.0
    for attempt in range(10):
        try:
            arn = cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": buildspec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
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


def _queue(ctx, sqs) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cbsch-dlq-")[:80],
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return url, arn


def _schedule(ctx, sch, role_arn: str, project_arn: str, mark: str, dlq_arn: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-cbsch-s-")[:64]
    overrides = {"environmentVariablesOverride": [
        {"name": "RUN_MARK", "value": mark, "type": "PLAINTEXT"}]}
    delay = 2.0
    for attempt in range(10):
        when = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            seconds=_FIRE_AFTER_S)
        try:
            sch.create_schedule(
                Name=name,
                ScheduleExpression=f"at({when.strftime('%Y-%m-%dT%H:%M:%S')})",
                ScheduleExpressionTimezone="UTC",
                FlexibleTimeWindow={"Mode": "OFF"},
                Target={"Arn": project_arn, "RoleArn": role_arn, "Input": json.dumps(overrides),
                        "RetryPolicy": {"MaximumRetryAttempts": 0,
                                        "MaximumEventAgeInSeconds": 300},
                        "DeadLetterConfig": {"Arn": dlq_arn}},
            )
            break
        except ClientError as exc:
            # The execution role may not be assumable yet right after it was created.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: sch.delete_schedule(Name=name), "ResourceNotFoundException"))
    return name


def _receive(sqs, url: str) -> list:
    return sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1,
                               MessageAttributeNames=["All"]).get("Messages", [])


def _marks(cb, project: str) -> list:
    """The RUN_MARK of every build of ``project``."""
    ids = cb.list_builds_for_project(projectName=project).get("ids", [])
    if not ids:
        return []
    marks = []
    for build in cb.batch_get_builds(ids=ids)["builds"]:
        env = {v["name"]: v["value"] for v in build["environment"]["environmentVariables"]}
        marks.append(env.get("RUN_MARK"))
    return marks


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html
@tags(
    "axis:rejection",
    "cap:c4",
    "cap:c7",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A schedule whose role may start builds only of another project starts no build: StartBuild's
    denial reaches the schedule's DLQ, while a twin role scoped to the project starts its build.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/configuring-schedule-dlq.html
    """
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")
    sch = ctx.client("scheduler")
    sqs = ctx.client("sqs")

    project = ctx.unique_name("sim2real-xsvc-cbsch-")[:60]
    build_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-cbsch-b-")[:64],
                       "codebuild.amazonaws.com", [])
    project_arn = _project(ctx, cb, project, build_role)
    ctx.on_cleanup(lambda: _finish_and_delete_builds(cb, project, 240))
    twin_url, twin_dlq = _queue(ctx, sqs)
    denied_url, denied_dlq = _queue(ctx, sqs)

    # The one broken thing: the denied role's StartBuild grant names a project never created.
    other_arn = f"{project_arn}-other"
    twin_role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-cbsch-t-")[:64],
                      "scheduler.amazonaws.com", [
                          {"Effect": "Allow", "Action": "codebuild:StartBuild",
                           "Resource": project_arn},
                          {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": twin_dlq}])
    denied_name = ctx.unique_name("sim2real-xsvc-cbsch-d-")[:64]
    denied_role = _role(ctx, iam, denied_name, "scheduler.amazonaws.com", [
        {"Effect": "Allow", "Action": "codebuild:StartBuild", "Resource": other_arn},
        {"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": denied_dlq}])

    twin_mark, denied_mark = ctx.unique_name("twin"), ctx.unique_name("denied")
    _schedule(ctx, sch, twin_role, project_arn, twin_mark, twin_dlq)
    denied_schedule = _schedule(ctx, sch, denied_role, project_arn, denied_mark, denied_dlq)

    deadline = time.monotonic() + min(600, (ctx.time_left() or 900.0) - 120)
    marks, dead = [], []
    while not (marks and dead):
        marks = marks or _marks(cb, project)
        dead = dead or _receive(sqs, denied_url)
        if time.monotonic() > deadline:
            raise AssertionError(f"build marks {marks!r}, denied dead letters {dead!r} by the deadline")
        time.sleep(2)

    assert len(dead) == 1, f"the denied schedule dead-lettered {len(dead)} messages: {dead!r}"
    attrs = {k: v.get("StringValue") for k, v in dead[0].get("MessageAttributes", {}).items()}
    assert attrs.get("ERROR_CODE") == "AccessDeniedException", (
        f"the dead letter carries ERROR_CODE {attrs.get('ERROR_CODE')!r}; attributes {attrs!r}"
    )
    want_schedule = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/default/{denied_schedule}"
    assert (attrs.get("SCHEDULE_ARN"), attrs.get("TARGET_ARN")) == (want_schedule, project_arn), (
        f"the dead letter names schedule {attrs.get('SCHEDULE_ARN')!r} and target "
        f"{attrs.get('TARGET_ARN')!r}"
    )
    message = attrs.get("ERROR_MESSAGE", "")
    caller = f"User: arn:aws:sts::{ctx.account}:assumed-role/{denied_name}/"
    # The session name of the assumed execution role is minted per invocation; grade its shape.
    session = message[len(caller):].split(" ", 1)[0] if message.startswith(caller) else ""
    assert re.fullmatch(r"[0-9a-f]{32}", session), (
        f"the denial does not name a session of the execution role: {message!r}"
    )
    denied = f" is not authorized to perform: codebuild:StartBuild on resource: {project_arn}"
    assert denied in message, f"ERROR_MESSAGE was {message!r}, expected it to deny StartBuild on the project"
    reason = " because no identity-based policy allows the codebuild:StartBuild action"
    assert message.startswith(caller) and message.endswith(reason), (
        f"ERROR_MESSAGE was {message!r}, expected the execution role's session denied by its own policy"
    )
    assert _receive(sqs, twin_url) == [], "the permitted twin schedule dead-lettered its call"
    final = _marks(cb, project)
    assert final == [twin_mark], (
        f"the project's builds carry marks {final!r}, expected only the twin's"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
