"""schedule-on-never-created-project-arn-dead-letters-not-found."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "schedule-on-never-created-project-arn-dead-letters-not-found"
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
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """A schedule whose target is the ARN of a CodeBuild project that does not exist dead-letters
    CodeBuild's not-found answer to StartBuild, while a twin on the real project starts its build.

    Reference: https://docs.aws.amazon.com/scheduler/latest/UserGuide/managing-targets-templated.html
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
    missing_url, missing_dlq = _queue(ctx, sqs)

    # The one broken thing: the target names a project in the same account that was never created.
    missing_arn = f"{project_arn}-absent"
    role = _role(ctx, iam, ctx.unique_name("sim2real-xsvc-cbsch-r-")[:64],
                 "scheduler.amazonaws.com", [
                     {"Effect": "Allow", "Action": "codebuild:StartBuild",
                      "Resource": [project_arn, missing_arn]},
                     {"Effect": "Allow", "Action": "sqs:SendMessage",
                      "Resource": [twin_dlq, missing_dlq]}])

    twin_mark, missing_mark = ctx.unique_name("twin"), ctx.unique_name("absent")
    _schedule(ctx, sch, role, project_arn, twin_mark, twin_dlq)
    missing_schedule = _schedule(ctx, sch, role, missing_arn, missing_mark, missing_dlq)

    deadline = time.monotonic() + min(600, (ctx.time_left() or 900.0) - 120)
    marks, dead = [], []
    while not (marks and dead):
        marks = marks or _marks(cb, project)
        dead = dead or _receive(sqs, missing_url)
        if time.monotonic() > deadline:
            raise AssertionError(f"build marks {marks!r}, not-found dead letters {dead!r} by the deadline")
        time.sleep(2)

    assert len(dead) == 1, f"the schedule on the absent project dead-lettered {len(dead)}: {dead!r}"
    attrs = {k: v.get("StringValue") for k, v in dead[0].get("MessageAttributes", {}).items()}
    assert attrs.get("ERROR_CODE") == "ResourceNotFoundException", (
        f"the dead letter carries ERROR_CODE {attrs.get('ERROR_CODE')!r}; attributes {attrs!r}"
    )
    missing_name = missing_arn.rsplit("/", 1)[1]
    message = attrs.get("ERROR_MESSAGE") or ""
    # The message names the project's ARN; grade its stable lead and the absent project's name.
    assert message.startswith("Project cannot be found: ") and message.endswith(f"/{missing_name}"), (
        f"ERROR_MESSAGE was {message!r}, expected a not-found message naming the absent project"
    )
    want_schedule = f"arn:aws:scheduler:{ctx.region}:{ctx.account}:schedule/default/{missing_schedule}"
    assert (attrs.get("SCHEDULE_ARN"), attrs.get("TARGET_ARN")) == (want_schedule, missing_arn), (
        f"the dead letter names schedule {attrs.get('SCHEDULE_ARN')!r} and target "
        f"{attrs.get('TARGET_ARN')!r}"
    )
    assert _receive(sqs, twin_url) == [], "the twin schedule on the real project dead-lettered"
    final = _marks(cb, project)
    assert final == [twin_mark], f"the real project's builds carry marks {final!r}, expected the twin's"
    lookup = cb.batch_get_projects(names=[missing_name])
    assert (lookup.get("projects"), lookup.get("projectsNotFound")) == ([], [missing_name]), (
        f"reading the absent project returned {lookup.get('projects')!r} / "
        f"{lookup.get('projectsNotFound')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
