"""parameter-store-project-without-environment-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-store-project-without-environment-type-rejected"
GROUP = "parameter-store-variables"
SERVICES = ["codebuild", "ssm"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_DONE = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(fn) -> tuple[str, str]:
    """``(code, message)`` ``fn`` is refused with; if it is accepted, raise with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got an accepted call: {answer!r}")


def _stop_if_running(cb, build_id: str) -> None:
    status = cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"]
    if status == "IN_PROGRESS":
        cb.stop_build(id=build_id)
        for _ in range(60):
            if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] in _DONE:
                return
            time.sleep(2)
        raise AssertionError(f"build {build_id!r} did not stop within its cleanup window")


def _finished(ctx, cb, build_id: str) -> dict:
    """The build once it reaches a terminal status, polled within the check's remaining time."""
    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 90.0))
    deadline = time.monotonic() + budget
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildStatus"] in _DONE:
            return build
        if time.monotonic() > deadline:
            raise AssertionError(
                f"build still {build['buildStatus']!r} in phase {build.get('currentPhase')!r} "
                f"after {budget:.0f}s"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateProject refuses an environment with no type even when it carries a Parameter Store
    variable; the same project with a type is created and its build reads the parameter's value.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/create-project.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")
    unvalidated = ctx.client("codebuild", config=Config(parameter_validation=False))

    param = "/" + ctx.unique_name("sim2real-xsvc-cbenv") + "/token"
    stored = ctx.unique_name("resolved-")
    ssm.put_parameter(Name=param, Value=stored, Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))

    role = ctx.unique_name("sim2real-xsvc-cbenv-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-token", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Action": "ssm:GetParameters",
            "Resource": f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{param}",
        }],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-token"), "NoSuchEntity"))

    project = ctx.unique_name("sim2real-xsvc-cbenv-")
    buildspec = "\n".join([
        "version: 0.2",
        "phases:",
        "  build:",
        "    commands:",
        f'      - test "$STORE_TOKEN" = "{stored}"',
        "      - echo token matched",
    ])
    untyped = {
        "image": _IMAGE,
        "computeType": "BUILD_GENERAL1_SMALL",
        "environmentVariables": [
            {"name": "STORE_TOKEN", "value": param, "type": "PARAMETER_STORE"},
        ],
    }
    request = {
        "name": project,
        "source": {"type": "NO_SOURCE", "buildspec": buildspec},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "serviceRole": role_arn,
        "timeoutInMinutes": 5,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": CHECK}],
    }

    code, message = _rejection(
        lambda: unvalidated.create_project(**request, environment=untyped))
    assert (code, message) == (
        "InvalidInputException", "Type is required for environment",
    ), f"CreateProject with no environment type answered {code!r}: {message!r}"
    missing = cb.batch_get_projects(names=[project])
    assert (missing["projects"], missing["projectsNotFound"]) == ([], [project]), (
        f"after the refusal BatchGetProjects answered {missing!r}"
    )

    typed = dict(untyped, type="LINUX_CONTAINER")
    for attempt in range(10):
        try:
            cb.create_project(**request, environment=typed)
            break
        except ClientError as exc:
            # A just-created service role is not yet assumable by CodeBuild.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project), "ResourceNotFoundException"))

    held = cb.batch_get_projects(names=[project])["projects"][0]["environment"]
    assert (held["type"], held["environmentVariables"]) == (
        "LINUX_CONTAINER",
        [{"name": "STORE_TOKEN", "value": param, "type": "PARAMETER_STORE"}],
    ), f"the created project holds environment {held!r}"

    build_id = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda: _stop_if_running(cb, build_id))
    build = _finished(ctx, cb, build_id)
    phases = {p["phaseType"]: p.get("phaseStatus") for p in build.get("phases", [])}
    assert (build["buildStatus"], phases.get("BUILD")) == ("SUCCEEDED", "SUCCEEDED"), (
        f"the build that compares the resolved variable ended {build['buildStatus']!r}, "
        f"phases {phases!r}, contexts {[p.get('contexts') for p in build.get('phases', [])]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
