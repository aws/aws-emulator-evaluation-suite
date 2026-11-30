"""cbnv-no-source-project-without-buildspec-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-no-source-project-without-buildspec-rejected"
GROUP = "negative-classes"
SERVICES = ["codebuild"]

#: The build image the project pins (CDK `LinuxBuildImage.AMAZON_LINUX_2_5`).
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild. Real AWS only: an
#: emulator has no propagation delay, so a refusal there is the answer, not a race.
_ROLE_DEADLINE_S = 90


def _cdk_buildspec(nodejs) -> str:
    """The inline buildspec exactly as CDK `BuildSpec.fromObject` renders it: JSON, indent 2.

    This is the byte shape the project stores in `source.buildspec` -- a JSON document,
    not YAML -- with the runtime version an INTEGER, because the stack declares `nodejs: 24`.
    """
    return json.dumps({
        "version": "0.2",
        "phases": {
            "install": {
                "runtime-versions": {"nodejs": nodejs},
                "commands": ["node -v", "npm -v"],
            },
        },
    }, indent=2)


def _delete_role(iam, role_name: str) -> None:
    for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
        iam.delete_role_policy(RoleName=role_name, PolicyName=pname)
    iam.delete_role(RoleName=role_name)


def _service_role(ctx) -> str:
    """A CodeBuild-assumable service role; its cleanup is registered before anything else uses it."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-cbnv-role-")
    arn = iam.create_role(
        RoleName=role_name,
        Path="/sim2real/",
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="cbnv-logs",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*",
                           "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                      "logs:PutLogEvents"]}],
        }),
    )
    return arn


def _project_kwargs(name: str, role: str, buildspec: str, **over) -> dict:
    """The project's shape: NO_SOURCE + inline buildspec, NO_ARTIFACTS, small AL2 5.0."""
    kwargs = {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": buildspec},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL"},
        "serviceRole": role,
    }
    kwargs.update(over)
    return kwargs


def _create_project(ctx, name: str, role: str, buildspec: str, **over) -> dict:
    """CreateProject, retrying ONLY the fresh-role refusal, bounded; cleanup registered on success."""
    cb = ctx.client("codebuild")
    # The fresh role propagates on its own clock; a target that accepts it at once never retries.
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        try:
            project = cb.create_project(**_project_kwargs(name, role, buildspec, **over))["project"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] == "InvalidInputException" and "sts:AssumeRole" in err["Message"]
                    and time.monotonic() < deadline):
                time.sleep(3)
                continue
            raise
    ctx.on_cleanup(lambda: cb.delete_project(name=name))
    return project


_SUCCEEDED = "<succeeded>"


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises, or (_SUCCEEDED, '') when it succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return _SUCCEEDED, ""


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProject with source NO_SOURCE and no buildspec is InvalidInputException with the exact
    message, and no project is left behind; the same call with the buildspec succeeds.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-nobs-")
    kwargs = _project_kwargs(name, role, "")
    kwargs["source"] = {"type": "NO_SOURCE"}
    code, message = _error(lambda: cb.create_project(**kwargs))
    if code == _SUCCEEDED:
        ctx.on_cleanup(lambda: cb.delete_project(name=name))
    expected_message = "Invalid input: a buildspec is required for source type NO_SOURCE"
    assert (code, message) == ("InvalidInputException", expected_message), (
        f"NO_SOURCE without a buildspec returned {code!r}: {message!r}, expected "
        f"InvalidInputException {expected_message!r}"
    )
    got = cb.batch_get_projects(names=[name])
    assert got["projects"] == [] and got["projectsNotFound"] == [name], (
        f"the refused create left a project: {got['projects']!r} / {got['projectsNotFound']!r}"
    )
    # Positive control: identical arguments plus the buildspec.
    _create_project(ctx, name, role, _cdk_buildspec(24))
    names = [p["name"] for p in cb.batch_get_projects(names=[name])["projects"]]
    assert names == [name], f"control create did not persist: {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
