"""codebuild-on-failure-retry-count-of-100-rejected-while-99-runs."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-on-failure-retry-count-of-100-rejected-while-99-runs"
GROUP = "buildspec-retry-bound"
SERVICES = ["codebuild", "secretsmanager"]

_TAG = "codebuild-retry-bound"
_IMAGE = "aws/codebuild/standard:7.0"
_BUILD_WAIT_S = 420.0

# Each run of the build phase appends one byte to a file in the build container; the phase
# succeeds once the byte count equals TARGET, which the build resolves from the secret.
_SPEC = (
    "version: 0.2\n"
    "env:\n"
    "  secrets-manager:\n"
    '    TARGET: "$RETRY_SECRET:needed"\n'
    "  exported-variables:\n"
    "    - RUNS\n"
    "phases:\n"
    "  build:\n"
    "    on-failure: {on_failure}\n"
    "    commands:\n"
    "      - printf r >> /tmp/phase-runs\n"
    '      - seen=$(cat /tmp/phase-runs); test "${{#seen}}" = "$TARGET"\n'
    "  post_build:\n"
    "    commands:\n"
    '      - seen=$(cat /tmp/phase-runs); export RUNS="runs-${{#seen}}"\n'
)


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


def _budget_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(1.0, min(want, left - 30.0))


def _build_role(ctx, secret_arn: str) -> str:
    """A CodeBuild service role that may read exactly the one secret."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cb-retry-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read-retry-secret", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
            "Resource": secret_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-retry-secret"),
        "NoSuchEntity"))
    return arn


def _create_project(ctx, cb, role_arn: str, secret_arn: str) -> str:
    """A NO_SOURCE project; CreateProject is retried while the new role's trust propagates."""
    name = ctx.unique_name("sim2real-xsvc-cb-retry-")
    args = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _SPEC.format(on_failure="RETRY-99")},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {
            "type": "LINUX_CONTAINER", "image": _IMAGE, "computeType": "BUILD_GENERAL1_SMALL",
            "environmentVariables": [
                {"name": "RETRY_SECRET", "value": secret_arn, "type": "PLAINTEXT"}],
        },
        "serviceRole": role_arn,
        "timeoutInMinutes": 5,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    }
    for attempt in range(10):
        try:
            cb.create_project(**args)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]
                    or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 8))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    return name


def _stop_if_running(cb, build_id: str) -> None:
    build = cb.batch_get_builds(ids=[build_id])["builds"]
    if build and not build[0]["buildComplete"]:
        cb.stop_build(id=build_id)


def _start(ctx, cb, project: str, on_failure: str) -> str:
    build_id = cb.start_build(
        projectName=project, buildspecOverride=_SPEC.format(on_failure=on_failure))["build"]["id"]
    ctx.on_cleanup(lambda b=build_id: _stop_if_running(cb, b))
    return build_id


def _finished(ctx, cb, build_ids: list[str]) -> dict:
    """Poll BatchGetBuilds until every build is complete; raise naming any that is not."""
    deadline = time.monotonic() + _budget_s(ctx, _BUILD_WAIT_S)
    while True:
        builds = {b["id"]: b for b in cb.batch_get_builds(ids=build_ids)["builds"]}
        if all(builds.get(i, {}).get("buildComplete") for i in build_ids):
            return builds
        if time.monotonic() >= deadline:
            pending = [i for i in build_ids if not builds.get(i, {}).get("buildComplete")]
            raise AssertionError(f"{len(pending)} build(s) never reported buildComplete")
        time.sleep(2)


def _phase_status(build: dict) -> dict:
    return {p["phaseType"]: p.get("phaseStatus") for p in build.get("phases", [])}


def _exported(build: dict) -> dict:
    return {v["name"]: v["value"] for v in build.get("exportedEnvironmentVariables") or []}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A buildspec whose on-failure is RETRY-100 fails the build in DOWNLOAD_SOURCE with
    YAML_FILE_ERROR before any command runs, while RETRY-99, the largest count accepted, runs.
    """
    cb = ctx.client("codebuild")
    sm = ctx.client("secretsmanager")

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-xsvc-cb-retry-"),
        SecretString=json.dumps({"needed": "1"}),
        Tags=[{"Key": "sim2real", "Value": _TAG}])["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    project = _create_project(ctx, cb, _build_role(ctx, secret_arn), secret_arn)

    largest = _start(ctx, cb, project, "RETRY-99")
    over = _start(ctx, cb, project, "RETRY-100")
    builds = _finished(ctx, cb, [largest, over])

    control = builds[largest]
    assert control["buildStatus"] == "SUCCEEDED", (
        f"RETRY-99 is an accepted count and the first run meets the target; build was "
        f"{control['buildStatus']!r} with phases {_phase_status(control)!r}"
    )
    assert _exported(control) == {"RUNS": "runs-1"}, (
        f"a build phase that succeeds at once is not retried, exported {_exported(control)!r}"
    )

    refused = builds[over]
    assert refused["buildStatus"] == "FAILED", (
        f"RETRY-100 is past the largest accepted count; build was {refused['buildStatus']!r} "
        f"with phases {_phase_status(refused)!r}"
    )
    failed = [p for p in refused.get("phases", []) if p.get("phaseStatus") == "FAILED"]
    assert [p["phaseType"] for p in failed] == ["DOWNLOAD_SOURCE"], (
        f"the count must be refused while the buildspec is read, and only there; phases "
        f"{_phase_status(refused)!r}"
    )
    codes = [c.get("statusCode") for c in failed[0].get("contexts") or []]
    assert codes == ["YAML_FILE_ERROR"], (
        f"the DOWNLOAD_SOURCE failure must be classified YAML_FILE_ERROR, contexts carried {codes!r}"
    )
    ran = [t for t in ("INSTALL", "PRE_BUILD", "BUILD", "POST_BUILD")
           if t in _phase_status(refused)]
    assert ran == [], f"no command phase may run for a refused buildspec, yet {ran!r} did"
    assert _exported(refused) == {}, (
        f"a build refused before its commands exported {_exported(refused)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
