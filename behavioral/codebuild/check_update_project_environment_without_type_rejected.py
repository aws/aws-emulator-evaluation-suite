"""update-project-environment-without-type-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-project-environment-without-type-rejected"
GROUP = "project-environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_OTHER_IMAGE = "aws/codebuild/standard:7.0"
_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo environment\n"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _create_project(cb, **request) -> None:
    """CreateProject, waiting out a fresh role that CodeBuild cannot assume yet."""
    for attempt in range(10):
        try:
            cb.create_project(**request)
            return
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidInputException" or "role" not in msg.lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProject refuses a replacement environment that names no type and leaves the project's
    environment as it was; the same update carrying a type is applied.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ProjectEnvironment.html"""
    cb = ctx.client("codebuild")
    raw = ctx.client("codebuild", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cb-envupd-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    project = ctx.unique_name("sim2real-cb-envupd-")[:150]
    _create_project(
        cb, name=project, source={"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        artifacts={"type": "NO_ARTIFACTS"}, serviceRole=role_arn,
        environment={"type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_SMALL",
                     "image": _IMAGE, "privilegedMode": False},
        tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project),
                             "ResourceNotFoundException"))

    before = cb.batch_get_projects(names=[project])["projects"][0]["environment"]

    # Differs from the stored environment in compute type, image and variables, so a partial
    # apply of any one member shows in the read-back.
    untyped = {"computeType": "BUILD_GENERAL1_MEDIUM", "image": _OTHER_IMAGE,
               "privilegedMode": False,
               "environmentVariables": [{"name": "STAGE", "value": "replaced",
                                         "type": "PLAINTEXT"}]}
    got = _refusal(lambda: raw.update_project(name=project, environment=untyped))
    assert got == ("InvalidInputException", "Type is required for environment"), (
        f"UpdateProject with an environment naming no type answered {got!r}")

    env = cb.batch_get_projects(names=[project])["projects"][0]["environment"]
    assert env == before, (
        f"the refused update changed the environment from {before!r} to {env!r}")

    applied = cb.update_project(name=project, environment=dict(untyped, type="LINUX_CONTAINER"))
    assert applied["project"]["environment"]["computeType"] == "BUILD_GENERAL1_MEDIUM", (
        f"the typed update returned computeType "
        f"{applied['project']['environment']['computeType']!r}")
    env = cb.batch_get_projects(names=[project])["projects"][0]["environment"]
    got_env = (env["type"], env["computeType"], env["image"], env["privilegedMode"],
               [(v["name"], v["value"], v["type"]) for v in env.get("environmentVariables", [])])
    want_env = ("LINUX_CONTAINER", "BUILD_GENERAL1_MEDIUM", _OTHER_IMAGE, False,
                [("STAGE", "replaced", "PLAINTEXT")])
    assert got_env == want_env, (
        f"after the typed update the environment reads {got_env!r}, expected {want_env!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
