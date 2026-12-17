"""update-project-environment-without-type-rejected-and-omitted-compute-type-reset-to-small."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-project-environment-without-type-rejected-and-omitted-compute-type-reset-to-small"
GROUP = "projects"
SERVICES = ["codebuild"]

_LABEL = "codebuild-update-partial-environment"
_FIRST_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_SECOND_IMAGE = "aws/codebuild/standard:7.0"
_ASSUME_REFUSED = (
    "CodeBuild is not authorized to perform: sts:AssumeRole on service role. Please verify that: "
    "1) The provided service role exists, 2) The role name is case-sensitive and matches exactly, "
    "and 3) The role has the necessary trust policy configured."
)
_NO_TYPE = "Type is required for environment"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success is a failure of the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was expected to be refused but returned {got!r}")


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo``; only the resource's own not-found codes count as done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _drop_role(iam, role: str) -> None:
    iam.delete_role(RoleName=role)


def _environment(cb, name: str) -> tuple:
    found = cb.batch_get_projects(names=[name])["projects"]
    assert len(found) == 1, f"BatchGetProjects found {len(found)} projects named as created"
    env = found[0]["environment"]
    return env["type"], env["computeType"], env["image"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProject whose environment omits type is refused with InvalidInputException and
    leaves the environment as it was; one that omits only computeType sets BUILD_GENERAL1_SMALL
    in place of the stored MEDIUM, and the whole structure is applied as sent.
    """
    cb = ctx.client("codebuild")
    # The SDK model marks type and computeType required; the service decides which it refuses.
    raw_cb = ctx.client("codebuild", config=Config(parameter_validation=False))
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cb-partial-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, role), "NoSuchEntity"))

    name = ctx.unique_name("sim2real-cb-partial-")
    spec = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": json.dumps(
            {"version": 0.2, "phases": {"build": {"commands": ["echo ready"]}}})},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _FIRST_IMAGE,
                        "computeType": "BUILD_GENERAL1_MEDIUM", "privilegedMode": False},
        "serviceRole": role_arn,
        "tags": [{"key": "sim2real", "value": _LABEL}],
    }
    for attempt in range(10):
        try:
            cb.create_project(**spec)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidInputException", _ASSUME_REFUSED):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_gone(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    before = _environment(cb, name)
    assert before == ("LINUX_CONTAINER", "BUILD_GENERAL1_MEDIUM", _FIRST_IMAGE), (
        f"the created project's environment read back as {before!r}"
    )

    got = _refusal(lambda: raw_cb.update_project(name=name, environment={"image": _SECOND_IMAGE}))
    assert got == ("InvalidInputException", _NO_TYPE), (
        f"an environment carrying only image gave {got!r}"
    )
    held = _environment(cb, name)
    assert held == before, f"the image-only update still changed the environment to {held!r}"

    got = _refusal(lambda: raw_cb.update_project(name=name, environment={
        "computeType": "BUILD_GENERAL1_SMALL", "image": _SECOND_IMAGE}))
    assert got == ("InvalidInputException", _NO_TYPE), (
        f"an environment carrying computeType and image but no type gave {got!r}"
    )
    held = _environment(cb, name)
    assert held == before, f"the update without type still changed the environment to {held!r}"

    reset = raw_cb.update_project(name=name, environment={
        "type": "LINUX_CONTAINER", "image": _SECOND_IMAGE})["project"]["environment"]
    assert (reset["computeType"], reset["image"]) == ("BUILD_GENERAL1_SMALL", _SECOND_IMAGE), (
        f"the update without computeType answered {(reset['computeType'], reset['image'])!r}"
    )
    after = _environment(cb, name)
    assert after == ("LINUX_CONTAINER", "BUILD_GENERAL1_SMALL", _SECOND_IMAGE), (
        f"after the update without computeType the project read back {after!r}"
    )

    applied = cb.update_project(name=name, environment={
        "type": "LINUX_CONTAINER", "computeType": "BUILD_GENERAL1_MEDIUM",
        "image": _FIRST_IMAGE})["project"]["environment"]
    assert (applied["computeType"], applied["image"]) == ("BUILD_GENERAL1_MEDIUM", _FIRST_IMAGE), (
        f"the full environment update answered {(applied['computeType'], applied['image'])!r}"
    )
    after = _environment(cb, name)
    assert after == ("LINUX_CONTAINER", "BUILD_GENERAL1_MEDIUM", _FIRST_IMAGE), (
        f"after the full environment update the project read back {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
