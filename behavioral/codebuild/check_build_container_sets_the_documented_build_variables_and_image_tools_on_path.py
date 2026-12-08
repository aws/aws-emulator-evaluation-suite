"""build-container-sets-the-documented-build-variables-and-image-tools-on-path."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "build-container-sets-the-documented-build-variables-and-image-tools-on-path"
GROUP = "build-environment"
SERVICES = ["codebuild"]

_TAG = [{"key": "sim2real", "value": CHECK}]
_UBUNTU = "aws/codebuild/standard:7.0"
_AL2023 = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
# Looked up with `command -v` inside the build, never run.
_TOOLS = tuple("sh uname python3 node java git aws".split())

# AWS_* names cannot be exported, so each value is copied into an exportable name first.
_SPEC = """version: 0.2
env:
  exported-variables:
    - GOT_BUILD_ID
    - GOT_BUILD_ARN
    - GOT_BUILD_NUMBER
    - GOT_INITIATOR
    - GOT_BUILD_IMAGE
    - GOT_REGION
    - GOT_DEFAULT_REGION
    - GOT_TOOLS
phases:
  build:
    commands:
      - 'export GOT_BUILD_ID="${CODEBUILD_BUILD_ID-__unset__}"'
      - 'export GOT_BUILD_ARN="${CODEBUILD_BUILD_ARN-__unset__}"'
      - 'export GOT_BUILD_NUMBER="${CODEBUILD_BUILD_NUMBER-__unset__}"'
      - 'export GOT_INITIATOR="${CODEBUILD_INITIATOR-__unset__}"'
      - 'export GOT_BUILD_IMAGE="${CODEBUILD_BUILD_IMAGE-__unset__}"'
      - 'export GOT_REGION="${AWS_REGION-__unset__}"'
      - 'export GOT_DEFAULT_REGION="${AWS_DEFAULT_REGION-__unset__}"'
      - 'GOT_TOOLS=""; for t in TOOL_LIST; do if command -v "$t" >/dev/null 2>&1; then GOT_TOOLS="$GOT_TOOLS $t=found"; else GOT_TOOLS="$GOT_TOOLS $t=missing"; fi; done; export GOT_TOOLS'
""".replace("TOOL_LIST", " ".join(_TOOLS))


def _wait_s(ctx, cap: float) -> float:
    """A wait no longer than ``cap`` and the runner's remaining time less a margin."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 20.0))


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _drop_project(cb, name: str) -> None:
    try:
        cb.delete_project(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _halt_build(cb, holder: dict) -> None:
    """Stop the build in ``holder`` if it is still running and wait until it is terminal."""
    build_id = holder.get("id")
    if not build_id:
        return
    found = cb.batch_get_builds(ids=[build_id])["builds"]
    if not found or found[0].get("buildComplete"):
        return
    cb.stop_build(id=build_id)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        found = cb.batch_get_builds(ids=[build_id])["builds"]
        if not found or found[0].get("buildComplete"):
            return
        time.sleep(2)
    raise AssertionError(f"build {build_id!r} was not terminal 45 s after StopBuild")


def _new_project(cb, name: str, role_arn: str) -> None:
    """CreateProject, retried while the fresh role's trust is not yet visible to CodeBuild."""
    for attempt in range(10):
        try:
            cb.create_project(
                name=name,
                source={"type": "NO_SOURCE", "buildspec": _SPEC},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _UBUNTU,
                             "computeType": "BUILD_GENERAL1_SMALL",
                             "privilegedMode": False},
                serviceRole=role_arn,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                timeoutInMinutes=10,
                tags=_TAG,
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "assume" not in err.get("Message", "").lower():
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _run_build(ctx, cb, project: str, image: str) -> tuple[dict, dict]:
    """Start one build on ``image`` and poll it to a terminal state; returns (started, final)."""
    holder: dict = {}
    ctx.on_cleanup(lambda h=holder: _halt_build(cb, h))
    started = cb.start_build(projectName=project, imageOverride=image)["build"]
    holder["id"] = started["id"]
    deadline = time.monotonic() + _wait_s(ctx, 600)
    while True:
        final = cb.batch_get_builds(ids=[started["id"]])["builds"][0]
        if final.get("buildComplete"):
            return started, final
        assert time.monotonic() < deadline, (
            f"build on {image!r} still {final.get('buildStatus')!r} in phase "
            f"{final.get('currentPhase')!r} when the wait ran out"
        )
        time.sleep(2)


def _exports(build: dict) -> dict:
    return {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables") or []}


def _grade(ctx, project: str, image: str, started: dict, final: dict, number: int) -> None:
    phases = [(p.get("phaseType"), p.get("phaseStatus")) for p in final.get("phases", [])]
    assert final["buildStatus"] == "SUCCEEDED", (
        f"the build on {image!r} ended {final['buildStatus']!r}; phases {phases!r}"
    )
    got = _exports(final)
    declared = {"GOT_BUILD_ID", "GOT_BUILD_ARN", "GOT_BUILD_NUMBER", "GOT_INITIATOR",
                "GOT_BUILD_IMAGE", "GOT_REGION", "GOT_DEFAULT_REGION", "GOT_TOOLS"}
    assert set(got) == declared, (
        f"on {image!r} BatchGetBuilds exported {sorted(got)!r}, expected {sorted(declared)!r}"
    )
    assert got["GOT_BUILD_ID"] == started["id"], (
        f"on {image!r} CODEBUILD_BUILD_ID was {got['GOT_BUILD_ID']!r}, StartBuild returned "
        f"{started['id']!r}"
    )
    id_shape = rf"{re.escape(project)}:[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}"
    assert re.fullmatch(id_shape, started["id"]), (
        f"the build id is not <project>:<uuid>: {started['id']!r}"
    )
    arn_shape = rf"arn:aws:codebuild:{re.escape(ctx.region)}:{ctx.account}:build/{id_shape}"
    assert re.fullmatch(arn_shape, got["GOT_BUILD_ARN"]), (
        f"on {image!r} CODEBUILD_BUILD_ARN {got['GOT_BUILD_ARN']!r} is not this build's ARN "
        f"in {ctx.region}"
    )
    assert got["GOT_BUILD_ARN"] == final["arn"], (
        f"on {image!r} CODEBUILD_BUILD_ARN {got['GOT_BUILD_ARN']!r} differs from the "
        f"BatchGetBuilds arn {final['arn']!r}"
    )
    assert final["buildNumber"] == number, (
        f"build {number} of a fresh project reported buildNumber {final['buildNumber']!r}"
    )
    assert got["GOT_BUILD_NUMBER"] == str(final["buildNumber"]), (
        f"on {image!r} CODEBUILD_BUILD_NUMBER was {got['GOT_BUILD_NUMBER']!r}, BatchGetBuilds "
        f"buildNumber is {final['buildNumber']!r}"
    )
    assert final.get("initiator"), f"BatchGetBuilds reported no initiator: {final.get('initiator')!r}"
    assert got["GOT_INITIATOR"] == final["initiator"], (
        f"on {image!r} CODEBUILD_INITIATOR differs from the build's initiator "
        f"(lengths {len(got['GOT_INITIATOR'] or '')} and {len(final['initiator'])})"
    )
    assert got["GOT_BUILD_IMAGE"] == image == final["environment"]["image"], (
        f"CODEBUILD_BUILD_IMAGE was {got['GOT_BUILD_IMAGE']!r}; the build ran "
        f"{final['environment']['image']!r}; requested {image!r}"
    )
    assert got["GOT_REGION"] == ctx.region, (
        f"on {image!r} AWS_REGION was {got['GOT_REGION']!r}, expected {ctx.region!r}"
    )
    assert got["GOT_DEFAULT_REGION"] == ctx.region, (
        f"on {image!r} AWS_DEFAULT_REGION was {got['GOT_DEFAULT_REGION']!r}, expected "
        f"{ctx.region!r}"
    )
    want_tools = " " + " ".join(f"{t}=found" for t in _TOOLS)
    assert got["GOT_TOOLS"] == want_tools, (
        f"on {image!r} command -v reported {got['GOT_TOOLS']!r}, expected {want_tools!r}"
    )


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Inside a build on standard:7.0 and on Amazon Linux standard:5.0 the documented variables
    name this build, its number, initiator, image and Region, and the image's tools are on PATH.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-env-ref-env-vars.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-cbenv-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role))

    project = ctx.unique_name("sim2real-cbenv-")
    _new_project(cb, project, role_arn)
    ctx.on_cleanup(lambda: _drop_project(cb, project))

    # Builds run one after another so the build numbers are 1 then 2.
    for number, image in ((1, _UBUNTU), (2, _AL2023)):
        started, final = _run_build(ctx, cb, project, image)
        _grade(ctx, project, image, started, final, number)

    stored = cb.batch_get_projects(names=[project])["projects"]
    assert [p["environment"]["image"] for p in stored] == [_UBUNTU], (
        f"the per-build image override changed the project: {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
