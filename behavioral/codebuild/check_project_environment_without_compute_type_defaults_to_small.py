"""project-environment-without-compute-type-defaults-to-small."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "project-environment-without-compute-type-defaults-to-small"
GROUP = "validation"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"
_SPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo ready\n"
_DEFAULT_COMPUTE = "BUILD_GENERAL1_SMALL"
_SECOND_COMPUTE = "BUILD_GENERAL1_MEDIUM"
_UNKNOWN = "BUILD_GENERAL1_TINY"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, but it returned {got!r}")


def _drop(undo, *gone: str):
    """Cleanup that runs ``undo`` and treats only the named not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _role(ctx, iam) -> str:
    """A role CodeBuild may assume, with no permissions: no build ever runs here."""
    name = ctx.unique_name("sim2real-cb-ct-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _environment(compute: str | None) -> dict:
    env = {"type": "LINUX_CONTAINER", "image": _IMAGE}
    if compute is not None:
        env["computeType"] = compute
    return env


def _stored(cb, name: str) -> dict:
    found = cb.batch_get_projects(names=[name])
    assert [p["name"] for p in found["projects"]] == [name], (
        f"BatchGetProjects did not return exactly the project {name!r}: {found!r}")
    return found["projects"][0]["environment"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A project environment without computeType is stored as BUILD_GENERAL1_SMALL on create and
    on update, while a computeType that names no compute type is refused and changes nothing.
    """
    cb = ctx.client("codebuild", config=Config(parameter_validation=False))
    role_arn = _role(ctx, ctx.client("iam"))
    bare = ctx.unique_name("sim2real-cb-ct-bare-")
    sized = ctx.unique_name("sim2real-cb-ct-sized-")

    def create(name: str, compute: str | None):
        return cb.create_project(
            name=name, source={"type": "NO_SOURCE", "buildspec": _SPEC},
            artifacts={"type": "NO_ARTIFACTS"}, environment=_environment(compute),
            serviceRole=role_arn, tags=[{"key": "sim2real", "value": CHECK}])

    # A fresh role becomes assumable by CodeBuild on its own clock; only that refusal retries.
    for attempt in range(10):
        try:
            made = create(sized, _SECOND_COMPUTE)["project"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidInputException" and "sts:AssumeRole" in err["Message"]
                    and attempt < 9):
                raise
            time.sleep(min(2.0 * 1.5 ** attempt, 15.0))
    ctx.on_cleanup(_drop(lambda: cb.delete_project(name=sized), "ResourceNotFoundException"))
    assert made["environment"]["computeType"] == _SECOND_COMPUTE, (
        f"a project created with {_SECOND_COMPUTE} answered {made['environment']!r}")

    answered = create(bare, None)["project"]
    ctx.on_cleanup(_drop(lambda: cb.delete_project(name=bare), "ResourceNotFoundException"))
    assert answered["environment"]["computeType"] == _DEFAULT_COMPUTE, (
        f"CreateProject without computeType answered {answered['environment']!r}")
    env = _stored(cb, bare)
    assert env["computeType"] == _DEFAULT_COMPUTE, (
        f"a project created without computeType reads back {env!r}")

    got = _refusal(lambda: cb.update_project(name=sized, environment=_environment(_UNKNOWN)))
    assert got == ("InvalidInputException", "Invalid compute type provided"), f"UpdateProject with {_UNKNOWN}: {got!r}"
    env = _stored(cb, sized)
    assert env["computeType"] == _SECOND_COMPUTE, (
        f"a refused update changed the stored environment to {env!r}")

    updated = cb.update_project(name=sized, environment=_environment(None))["project"]
    assert updated["environment"]["computeType"] == _DEFAULT_COMPUTE, (
        f"UpdateProject without computeType answered {updated['environment']!r}")
    env = _stored(cb, sized)
    assert env["computeType"] == _DEFAULT_COMPUTE, (
        f"after an update without computeType the project reads back {env!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
