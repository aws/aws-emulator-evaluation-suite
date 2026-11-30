"""cbnv-update-of-an-absent-project-rejected-not-found."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-update-of-an-absent-project-rejected-not-found"
GROUP = "negative-classes"
SERVICES = ["codebuild"]

#: The build image the project pins (CDK `LinuxBuildImage.AMAZON_LINUX_2_5`).
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild, bounded so a target
#: that is consistent at once (an emulator) pays nothing.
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


def _derive_nodejs(buildspec: str) -> str:
    """The task's derivation: parse the stored buildspec document and walk to the nodejs runtime.

    Computes `json.load(...)["phases"]["install"]["runtime-versions"]["nodejs"]`
    rendered with `print`, so an integer 24 and a string "24" both answer "24".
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
    """The (code, message) fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProject on an absent name is ResourceNotFoundException even carrying a body that is
    itself invalid on the real project: existence is checked before the body. The identical body
    against the real project surfaces that body error instead, and a well-formed update succeeds.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-ghost-")
    ghost = name + "-ghost"
    _create_project(ctx, name, role, _cdk_buildspec(24))

    malformed = {"type": "NO_SOURCE", "buildspec": ""}
    got = _error(lambda: cb.update_project(name=ghost, source=malformed))
    assert got == ("ResourceNotFoundException", "Project does not exist"), (
        f"updating absent {ghost!r} with a body invalid on its own terms returned {got!r}, "
        f"expected a not-found before the body is ever validated"
    )
    assert cb.batch_get_projects(names=[ghost])["projectsNotFound"] == [ghost], (
        f"the refused update materialised {ghost!r}"
    )

    got = _error(lambda: cb.update_project(name=name, source=malformed))
    assert got == (
        "InvalidInputException",
        "Invalid input: a buildspec is required for source type NO_SOURCE",
    ), f"the same malformed body against the real project {name!r} returned {got!r}"

    cb.update_project(name=name, source={"type": "NO_SOURCE", "buildspec": _cdk_buildspec(22)})
    stored = cb.batch_get_projects(names=[name])["projects"][0]["source"]["buildspec"]
    assert _derive_nodejs(stored) == "22", f"control update derived {_derive_nodejs(stored)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
