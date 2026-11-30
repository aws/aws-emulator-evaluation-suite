"""cbnv-update-project-buildspec-moves-the-derived-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-update-project-buildspec-moves-the-derived-version"
GROUP = "representation"
SERVICES = ["codebuild"]

#: CDK `LinuxBuildImage.AMAZON_LINUX_2_5`.
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild (IAM propagation).
_ROLE_DEADLINE_S = 90


def _cdk_buildspec(nodejs) -> str:
    """The inline buildspec as CDK `BuildSpec.fromObject` renders it: JSON, indent 2.

    The runtime version is an INTEGER, as a CDK stack declaring `nodejs: 24` stores it.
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
    """Parse the stored buildspec and return its nodejs runtime version as printed text.

    An integer 24 and a string "24" both answer "24".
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
    """Project shape: NO_SOURCE + inline buildspec, NO_ARTIFACTS, small AL2 5.0."""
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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateProject replacing only the source moves the derived nodejs version 24 -> 22, leaves the
    environment untouched, and advances `lastModified` while `created` stays fixed.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-upd-")
    _create_project(ctx, name, role, _cdk_buildspec(24))
    before = cb.batch_get_projects(names=[name])["projects"][0]
    assert _derive_nodejs(before["source"]["buildspec"]) == "24", (
        f"pre-update derivation answered {_derive_nodejs(before['source']['buildspec'])!r}"
    )

    updated = cb.update_project(name=name,
                                source={"type": "NO_SOURCE", "buildspec": _cdk_buildspec(22)})["project"]
    assert updated["source"]["buildspec"] == _cdk_buildspec(22), (
        f"UpdateProject echoed {updated['source']['buildspec']!r}"
    )

    after = cb.batch_get_projects(names=[name])["projects"][0]
    assert _derive_nodejs(after["source"]["buildspec"]) == "22", (
        f"post-update derivation answered {_derive_nodejs(after['source']['buildspec'])!r}, "
        f"expected '22'"
    )
    assert after["environment"] == before["environment"], (
        f"an update naming only source changed environment: {before['environment']!r} -> "
        f"{after['environment']!r}"
    )
    assert after["serviceRole"] == before["serviceRole"], (
        f"serviceRole moved: {before['serviceRole']!r} -> {after['serviceRole']!r}"
    )
    assert after["created"] == before["created"], (
        f"created moved across an update: {before['created']!r} -> {after['created']!r}"
    )
    assert after["lastModified"] > before["lastModified"], (
        f"lastModified did not advance: {before['lastModified']!r} -> {after['lastModified']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
