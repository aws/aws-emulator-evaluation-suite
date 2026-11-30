"""cbnv-duplicate-project-name-rejected-and-keeps-the-first-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-duplicate-project-name-rejected-and-keeps-the-first-version"
GROUP = "negative-classes"
SERVICES = ["codebuild"]

#: A small, low-cost Amazon Linux 2 CodeBuild image (CDK `LinuxBuildImage.AMAZON_LINUX_2_5`).
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild.
_ROLE_DEADLINE_S = 90


def _cdk_buildspec(nodejs) -> str:
    """An inline NO_SOURCE buildspec as JSON (not YAML), indent 2, with an integer nodejs
    runtime version -- the shape `BuildSpec.fromObject` renders.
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


def _derive_nodejs(buildspec: str) -> str:
    """Parse the stored buildspec document and read the configured nodejs runtime version,
    tolerant of it being stored as an integer or a string.
    """
    doc = json.loads(buildspec)
    return str(doc["phases"]["install"]["runtime-versions"]["nodejs"])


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
    """A minimal-cost CreateProject shape: NO_SOURCE + inline buildspec, NO_ARTIFACTS, small AL2 5.0."""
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateProject under the same name, declaring nodejs 22, is
    ResourceAlreadyExistsException with the exact message naming the project's ARN, and the
    configured version stays 24: the stored project keeps its FIRST declaration, never the second.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-dup-")
    first = _create_project(ctx, name, role, _cdk_buildspec(24))
    code, message = _error(
        lambda: cb.create_project(**_project_kwargs(name, role, _cdk_buildspec(22)))
    )
    assert (code, message) == (
        "ResourceAlreadyExistsException",
        f"Project already exists: arn:aws:codebuild:{ctx.region}:{ctx.account}:project/{name}",
    ), (code, message)
    got = cb.batch_get_projects(names=[name])["projects"]
    assert len(got) == 1, f"expected one project named {name!r}, got {len(got)}"
    assert _derive_nodejs(got[0]["source"]["buildspec"]) == "24", (
        f"the duplicate create overwrote the version: {_derive_nodejs(got[0]['source']['buildspec'])!r}"
    )
    assert got[0]["created"] == first["created"], (
        f"created moved: {first['created']!r} -> {got[0]['created']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
