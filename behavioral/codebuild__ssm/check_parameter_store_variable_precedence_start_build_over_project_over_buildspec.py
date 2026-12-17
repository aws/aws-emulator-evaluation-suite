"""parameter-store-variable-precedence-start-build-over-project-over-buildspec."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-store-variable-precedence-start-build-over-project-over-buildspec"
GROUP = "parameter-store-variables"
SERVICES = ["codebuild", "ssm"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_OVER = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}


def _swallow_missing(undo, *missing: str):
    """Run ``undo`` as a cleanup; only the listed not-found codes are taken as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _buildspec(spec_param: str, values: dict[str, str]) -> str:
    """A buildspec mapping two variables from Parameter Store and labelling which value arrived."""
    lines = [
        "version: 0.2",
        "env:",
        "  parameter-store:",
        f"    PICKED: {spec_param}",
        f"    SPEC_ONLY: {spec_param}",
        "  exported-variables:",
        "    - PICKED_FROM",
        "    - SPEC_ONLY_FROM",
        "phases:",
        "  build:",
        "    commands:",
        "      - export PICKED_FROM=unknown",
        "      - export SPEC_ONLY_FROM=unknown",
    ]
    for label, value in values.items():
        lines.append(f'      - if [ "$PICKED" = "{value}" ]; then export PICKED_FROM={label}; fi')
        lines.append(
            f'      - if [ "$SPEC_ONLY" = "{value}" ]; then export SPEC_ONLY_FROM={label}; fi')
    return "\n".join(lines)


def _quit_build(cb, build_id: str) -> None:
    """Stop the build if it still runs and wait for a terminal status."""
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] not in _OVER:
        cb.stop_build(id=build_id)
    for _ in range(45):
        if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] in _OVER:
            return
        time.sleep(2)
    raise AssertionError("a build stayed non-terminal through its cleanup wait")


def _both_done(ctx, cb, ids: list[str]) -> dict[str, dict]:
    left = ctx.time_left()
    cap = 720.0 if left is None else max(30.0, min(720.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        got = {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}
        waiting = [i for i in ids if not got.get(i, {}).get("buildComplete")]
        if not waiting:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(waiting)} build(s) incomplete after {cap:.0f}s, phases "
                f"{[got.get(i, {}).get('currentPhase') for i in waiting]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A variable named in the buildspec's parameter-store map, the project and a StartBuild
    override resolves from the override, else the project; a buildspec-only one keeps its value.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/build-spec-ref.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    base = "/" + ctx.unique_name("sim2real-xsvc-cbprec")
    params, values = {}, {}
    for label in ("buildspec", "project", "startbuild"):
        name, value = f"{base}/{label}", ctx.unique_name(f"{label}-")
        ssm.put_parameter(Name=name, Value=value, Type="String",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])
        ctx.on_cleanup(_swallow_missing(lambda n=name: ssm.delete_parameter(Name=n),
                                        "ParameterNotFound"))
        params[label], values[label] = name, value

    role = ctx.unique_name("sim2real-xsvc-cbprec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-three", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "ssm:GetParameters",
            "Resource": [f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{p}"
                         for p in params.values()],
        }]}))
    ctx.on_cleanup(_swallow_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-three"), "NoSuchEntity"))

    project = ctx.unique_name("sim2real-xsvc-cbprec-")
    project_var = {"name": "PICKED", "value": params["project"], "type": "PARAMETER_STORE"}
    for attempt in range(10):
        try:
            cb.create_project(
                name=project,
                source={"type": "NO_SOURCE",
                        "buildspec": _buildspec(params["buildspec"], values)},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False,
                             "environmentVariables": [project_var]},
                serviceRole=role_arn,
                timeoutInMinutes=5,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # CodeBuild refuses a service role it cannot assume yet; the trust settles shortly.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_swallow_missing(lambda: cb.delete_project(name=project),
                                    "ResourceNotFoundException"))

    stored = cb.batch_get_projects(names=[project])["projects"]
    assert [p["environment"].get("environmentVariables") for p in stored] == [[project_var]], (
        f"the project stores environment variables "
        f"{[p['environment'].get('environmentVariables') for p in stored]!r}"
    )

    plain = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda bid=plain: _quit_build(cb, bid))
    override_var = {"name": "PICKED", "value": params["startbuild"], "type": "PARAMETER_STORE"}
    overridden = cb.start_build(projectName=project,
                                environmentVariablesOverride=[override_var])["build"]["id"]
    ctx.on_cleanup(lambda bid=overridden: _quit_build(cb, bid))
    assert plain != overridden and all(b.startswith(f"{project}:") for b in (plain, overridden)), (
        f"StartBuild ids {plain!r} and {overridden!r} are not two distinct <project>:<id> values"
    )

    done = _both_done(ctx, cb, [plain, overridden])
    labels = {}
    for tag, bid in (("no override", plain), ("override", overridden)):
        build = done[bid]
        steps = [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]
        assert build["buildStatus"] == "SUCCEEDED", (
            f"the {tag} build ended {build['buildStatus']!r}; phases {steps!r}"
        )
        labels[tag] = {v["name"]: v.get("value")
                       for v in build.get("exportedEnvironmentVariables") or []}

    assert labels["no override"] == {"PICKED_FROM": "project", "SPEC_ONLY_FROM": "buildspec"}, (
        f"without an override the build saw {labels['no override']!r}; the project's parameter "
        f"must beat the buildspec's and the buildspec-only variable keep its own"
    )
    assert labels["override"] == {"PICKED_FROM": "startbuild", "SPEC_ONLY_FROM": "buildspec"}, (
        f"with a StartBuild override the build saw {labels['override']!r}; the override's "
        f"parameter must win and the buildspec-only variable keep its own"
    )
    reported = [v for v in done[overridden]["environment"].get("environmentVariables", [])
                if v["name"] == "PICKED"]
    assert reported == [override_var], (
        f"the overridden build reports PICKED as {reported!r}, expected only the override"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
