"""start-build-override-wins-and-a-pre-build-export-reaches-the-build-phase."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-override-wins-and-a-pre-build-export-reaches-the-build-phase"
GROUP = "environment"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_TAG = "start-build-env-handoff"

# One name is defined in all three places, one only in the buildspec. pre_build exports a value
# built from the buildspec-only name; build copies what it sees into a name of its own.
_BUILDSPEC = """version: 0.2
env:
  variables:
    LAYERED: "set-in-buildspec"
    SPEC_ONLY: "spec-value"
  exported-variables:
    - LAYERED
    - SPEC_ONLY
    - HANDOFF
    - BUILD_SAW
phases:
  pre_build:
    commands:
      - export HANDOFF="handed-$SPEC_ONLY"
  build:
    commands:
      - export BUILD_SAW="build-got-$HANDOFF-$LAYERED"
"""


def _teardown(undo, *gone: str):
    """Run ``undo`` at cleanup; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _remove_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx) -> str:
    """A role only CodeBuild may assume; a build with no source, logs or artifacts needs no grant."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cb-envhand-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    return arn


def _create_project(cb, args: dict) -> None:
    """CreateProject, waiting out a new role that CodeBuild cannot assume yet."""
    delay = 2.0
    for attempt in range(10):
        try:
            cb.create_project(**args)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)


def _bounded(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(0.0, min(want_s, left - 30.0))


def _finish(ctx, cb, build_id: str, want_s: float) -> dict:
    """BatchGetBuilds until the build is complete; raises once the wait runs out."""
    deadline = time.monotonic() + _bounded(ctx, want_s)
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build["buildComplete"]:
            return build
        if time.monotonic() >= deadline:
            raise AssertionError(f"build still {build['buildStatus']!r} after the wait; "
                                 f"phases={[p['phaseType'] for p in build.get('phases', [])]!r}")
        time.sleep(2)


def _stop_and_settle(ctx, cb, build_id: str) -> None:
    """Stop a build still running and wait for it to end, so its role outlives it."""
    if not cb.batch_get_builds(ids=[build_id])["builds"][0]["buildComplete"]:
        cb.stop_build(id=build_id)
    _finish(ctx, cb, build_id, 120)


def _phase_report(build: dict) -> list:
    return [(p["phaseType"], p.get("phaseStatus"), [c.get("message") for c in p.get("contexts", [])])
            for p in build.get("phases", [])]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A name set in the buildspec, the project and the StartBuild override takes the override,
    a buildspec-only name keeps its value, and a pre_build export is visible in build.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    cb = ctx.client("codebuild")
    role_arn = _service_role(ctx)
    name = ctx.unique_name("sim2real-cb-envhand-")
    _create_project(cb, {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {
            "type": "LINUX_CONTAINER", "image": _IMAGE, "computeType": "BUILD_GENERAL1_SMALL",
            "environmentVariables": [
                {"name": "LAYERED", "value": "set-on-project", "type": "PLAINTEXT"}],
        },
        "serviceRole": role_arn,
        "timeoutInMinutes": 10,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    })
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))

    build_id = cb.start_build(
        projectName=name,
        environmentVariablesOverride=[
            {"name": "LAYERED", "value": "set-at-start", "type": "PLAINTEXT"}],
    )["build"]["id"]
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, cb, build_id))

    build = _finish(ctx, cb, build_id, 600)
    assert build["buildStatus"] == "SUCCEEDED", (
        f"build ended {build['buildStatus']!r}, expected SUCCEEDED; phases={_phase_report(build)!r}")

    exported = {v["name"]: v["value"] for v in build.get("exportedEnvironmentVariables", [])}
    assert set(exported) == {"LAYERED", "SPEC_ONLY", "HANDOFF", "BUILD_SAW"}, (
        f"exportedEnvironmentVariables names are {sorted(exported)!r}, "
        f"expected the four the buildspec lists")
    assert exported["LAYERED"] == "set-at-start", (
        f"a name set in the buildspec, the project and the override read {exported['LAYERED']!r}, "
        f"expected the override's 'set-at-start'")
    assert exported["SPEC_ONLY"] == "spec-value", (
        f"a name set only in the buildspec read {exported['SPEC_ONLY']!r}, expected 'spec-value'")
    assert exported["HANDOFF"] == "handed-spec-value", (
        f"pre_build's export read {exported['HANDOFF']!r} at the end, expected 'handed-spec-value'")
    assert exported["BUILD_SAW"] == "build-got-handed-spec-value-set-at-start", (
        f"the build phase saw {exported['BUILD_SAW']!r}, expected pre_build's export and the "
        f"override: 'build-got-handed-spec-value-set-at-start'")

    stored = cb.batch_get_projects(names=[name])["projects"][0]["environment"]
    kept = [(v["name"], v["value"]) for v in stored.get("environmentVariables", [])]
    assert kept == [("LAYERED", "set-on-project")], (
        f"after an overridden build the project stores {kept!r}, expected its own "
        f"[('LAYERED', 'set-on-project')]")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
