"""cbnv-yaml-buildspec-round-trips-and-derives-a-string-version."""
from __future__ import annotations

import json
import time

import yaml
from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-yaml-buildspec-round-trips-and-derives-a-string-version"
GROUP = "representation"
SERVICES = ["codebuild"]

#: The image CDK pins (CDK `LinuxBuildImage.AMAZON_LINUX_2_5`).
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild. Real AWS only: an
#: emulator has no propagation delay, so a refusal there is the answer, not a race.
_ROLE_DEADLINE_S = 90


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
    """The project shape: NO_SOURCE + inline buildspec, NO_ARTIFACTS, small AL2 5.0."""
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A YAML-text buildspec, comment included, is stored verbatim and still yields its version.

    A re-serialisation would drop the comment and could unquote "22" into an integer.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-yaml-")
    spec = (
        "# sim2real: inline buildspec authored as YAML text\n"
        "version: 0.2\n"
        "phases:\n"
        "  install:\n"
        "    runtime-versions:\n"
        "      nodejs: \"22\"\n"
        "    commands:\n"
        "      - node -v\n"
    )
    _create_project(ctx, name, role, spec)
    stored = cb.batch_get_projects(names=[name])["projects"][0]["source"]["buildspec"]
    assert stored == spec, f"the YAML buildspec was rewritten: {stored!r} != {spec!r}"
    runtime = yaml.safe_load(stored)["phases"]["install"]["runtime-versions"]
    assert runtime == {"nodejs": "22"}, (
        f"runtime-versions parsed as {runtime!r}; the quoted version must stay the string '22'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
