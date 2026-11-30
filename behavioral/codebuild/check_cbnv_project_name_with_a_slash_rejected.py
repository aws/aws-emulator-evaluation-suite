"""cbnv-project-name-with-a-slash-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-project-name-with-a-slash-rejected"
GROUP = "negative-classes"
SERVICES = ["codebuild"]

#: The build image the project pins (CDK `LinuxBuildImage.AMAZON_LINUX_2_5`).
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild; a target that is
#: consistent at once passes on the first try.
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
    """The (code, message) fn() raises; raises AssertionError if it instead succeeds."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be rejected, but it succeeded and returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A project name containing '/' is rejected as InvalidInputException, with the exact message
    CodeBuild returns, at both CreateProject and BatchGetProjects; the same name with '-' in its
    place is accepted, so the rejection is about the character, not the name's length or existence.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    good = ctx.unique_name("sim2real-cbnv-slash-")
    bad = good[: len("sim2real-cbnv")] + "/" + good[len("sim2real-cbnv") + 1:]

    def _create_bad():
        return cb.create_project(**_project_kwargs(bad, role, _cdk_buildspec(24)))

    try:
        code, message = _error(_create_bad)
    except AssertionError:
        ctx.on_cleanup(lambda: cb.delete_project(name=bad))
        raise
    expected_message = (
        "Invalid characters in project name. Only alphanumeric characters, dash, and "
        "underscore are supported"
    )
    assert (code, message) == ("InvalidInputException", expected_message), (
        f"name {bad!r} returned {(code, message)!r}, expected "
        f"('InvalidInputException', {expected_message!r})"
    )

    # BatchGetProjects validates the name the same way CreateProject does: a malformed name
    # is rejected outright with the identical message, not reported via projectsNotFound.
    bg_code, bg_message = _error(lambda: cb.batch_get_projects(names=[bad]))
    assert (bg_code, bg_message) == ("InvalidInputException", expected_message), (
        f"BatchGetProjects on {bad!r} returned {(bg_code, bg_message)!r}, expected "
        f"('InvalidInputException', {expected_message!r})"
    )

    # Effect absent, via a read that does not itself validate its input: the rejected name
    # never came into being.
    names, token = [], None
    while True:
        resp = cb.list_projects(nextToken=token) if token else cb.list_projects()
        names.extend(resp.get("projects", []))
        token = resp.get("nextToken")
        if not token:
            break
    assert bad not in names, f"rejected CreateProject must leave no project behind: {bad!r} in {names!r}"

    # Positive control, same characters minus the slash: the rejection is about the '/', not
    # about this name shape or the role or buildspec shared with the rejected attempt.
    _create_project(ctx, good, role, _cdk_buildspec(24))
    listed = [p["name"] for p in cb.batch_get_projects(names=[good])["projects"]]
    assert listed == [good], f"control create of {good!r} did not persist: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
