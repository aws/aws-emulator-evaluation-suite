"""codebuild-unrecognised-on-failure-value-runs-the-phase-once-like-no-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "codebuild-unrecognised-on-failure-value-runs-the-phase-once-like-no-value"
GROUP = "buildspec-on-failure"
SERVICES = ["codebuild", "secretsmanager"]

_TAG = "codebuild-on-failure-value"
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


def _spec(on_failure: str | None) -> str:
    """The buildspec with the given on-failure value, or with no on-failure key at all."""
    if on_failure is None:
        return _SPEC.replace("    on-failure: {on_failure}\n", "").format()
    return _SPEC.format(on_failure=on_failure)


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
        "source": {"type": "NO_SOURCE", "buildspec": _spec("RETRY")},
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


def _start(ctx, cb, project: str, on_failure: str | None) -> str:
    build_id = cb.start_build(
        projectName=project, buildspecOverride=_spec(on_failure))["build"]["id"]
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An on-failure value outside ABORT, CONTINUE and the RETRY forms is not refused: the build runs
    and its failing phase runs once, as with no on-failure key, while bare RETRY reruns it.
    """
    cb = ctx.client("codebuild")
    sm = ctx.client("secretsmanager")

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-xsvc-cb-onfail-"),
        SecretString=json.dumps({"needed": "2"}),
        Tags=[{"Key": "sim2real", "Value": _TAG}])["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException"))

    project = _create_project(ctx, cb, _build_role(ctx, secret_arn), secret_arn)

    unknown = _start(ctx, cb, project, "SKIP")
    absent = _start(ctx, cb, project, None)
    retried = _start(ctx, cb, project, "RETRY")
    builds = _finished(ctx, cb, [unknown, absent, retried])

    control = builds[retried]
    assert control["buildStatus"] == "SUCCEEDED", (
        f"bare RETRY reruns the failing phase, so its second run meets the target; build was "
        f"{control['buildStatus']!r} with phases {_phase_status(control)!r}"
    )
    assert _exported(control) == {"RUNS": "runs-2"}, (
        f"bare RETRY must stop rerunning once the phase succeeds, exported {_exported(control)!r}"
    )

    for label, build_id in (("SKIP", unknown), ("no on-failure key", absent)):
        build = builds[build_id]
        statuses = _phase_status(build)
        assert build["buildStatus"] == "FAILED", (
            f"with {label} the failing phase is not retried, so the build fails; it was "
            f"{build['buildStatus']!r} with phases {statuses!r}"
        )
        assert statuses.get("DOWNLOAD_SOURCE") == "SUCCEEDED", (
            f"with {label} the buildspec must be accepted when it is read, phases {statuses!r}"
        )
        assert (statuses.get("BUILD"), statuses.get("POST_BUILD")) == ("FAILED", "SUCCEEDED"), (
            f"with {label} the BUILD phase fails and POST_BUILD still runs, phases {statuses!r}"
        )
        assert _exported(build) == {"RUNS": "runs-1"}, (
            f"with {label} the build phase must run exactly once, exported {_exported(build)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
