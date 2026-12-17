"""start-build-override-variable-type-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-build-override-variable-type-outside-enum-rejected"
GROUP = "parameter-store-variables"
SERVICES = ["codebuild", "ssm"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_ENDED = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_BAD_TYPE = "PARAMETERSTORE"


def _skip_absent(undo, *missing: str):
    """A cleanup that accepts only the given not-found codes as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refused_with(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` fails with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused; it returned {answer!r}")


def _wind_down(cb, build_id: str) -> None:
    """Stop a build that is still running, then wait until it has ended."""
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] not in _ENDED:
        cb.stop_build(id=build_id)
    for _ in range(45):
        if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] in _ENDED:
            return
        time.sleep(2)
    raise AssertionError("the build never ended while cleanup waited")


def _project_builds(cb, project: str) -> list[str]:
    ids: list[str] = []
    kwargs = {"projectName": project}
    while True:
        page = cb.list_builds_for_project(**kwargs)
        ids.extend(page.get("ids", []))
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartBuild refuses an environment variable override whose type is outside the enum and
    starts no build; the same override typed PARAMETER_STORE builds with the parameter's value.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_EnvironmentVariable.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    param = "/" + ctx.unique_name("sim2real-xsvc-cbenum") + "/value"
    expected = ctx.unique_name("held-")
    ssm.put_parameter(Name=param, Value=expected, Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_skip_absent(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))

    role = ctx.unique_name("sim2real-xsvc-cbenum-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_skip_absent(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-value", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "ssm:GetParameters",
            "Resource": f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{param}"}]}))
    ctx.on_cleanup(_skip_absent(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-value"), "NoSuchEntity"))

    spec = "\n".join([
        "version: 0.2",
        "env:",
        "  exported-variables:",
        "    - MATCHED",
        "phases:",
        "  build:",
        "    commands:",
        "      - export MATCHED=no",
        f'      - if [ "$FROM_STORE" = "{expected}" ]; then export MATCHED=yes; fi',
    ])
    project = ctx.unique_name("sim2real-xsvc-cbenum-")
    for attempt in range(10):
        try:
            cb.create_project(
                name=project,
                source={"type": "NO_SOURCE", "buildspec": spec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
                serviceRole=role_arn,
                timeoutInMinutes=5,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # The service role is refused until CodeBuild can assume it.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_skip_absent(lambda: cb.delete_project(name=project),
                                "ResourceNotFoundException"))

    def bad_start() -> dict:
        started = cb.start_build(projectName=project, environmentVariablesOverride=[
            {"name": "FROM_STORE", "value": param, "type": _BAD_TYPE}])
        ctx.on_cleanup(lambda bid=started["build"]["id"]: _wind_down(cb, bid))
        return started

    code, message = _refused_with(bad_start)
    assert (code, message) == (
        "InvalidInputException", f"Invalid environment variable type provided: {_BAD_TYPE}",
    ), (
        f"StartBuild with variable type {_BAD_TYPE!r} answered {code!r}: {message!r}"
    )
    before = _project_builds(cb, project)
    assert before == [], f"the refused StartBuild left builds {before!r} on the project"

    good = {"name": "FROM_STORE", "value": param, "type": "PARAMETER_STORE"}
    build_id = cb.start_build(projectName=project,
                              environmentVariablesOverride=[good])["build"]["id"]
    ctx.on_cleanup(lambda bid=build_id: _wind_down(cb, bid))
    assert build_id.startswith(f"{project}:"), f"StartBuild returned id {build_id!r}"
    left = ctx.time_left()
    cap = 600.0 if left is None else max(30.0, min(600.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build.get("buildComplete"):
            break
        assert time.monotonic() < deadline, (
            f"the control build is still in {build.get('currentPhase')!r} after {cap:.0f}s"
        )
        time.sleep(2)
    steps = [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the PARAMETER_STORE override build ended {build['buildStatus']!r}; phases {steps!r}"
    )
    out = {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables") or []}
    assert out == {"MATCHED": "yes"}, (
        f"the build exported {out!r}; FROM_STORE did not resolve to the parameter's value"
    )
    for _ in range(15):
        after = _project_builds(cb, project)
        if build_id in after:
            break
        time.sleep(2)
    assert after == [build_id], (
        f"ListBuildsForProject holds {len(after)} build(s), expected only the control build"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
