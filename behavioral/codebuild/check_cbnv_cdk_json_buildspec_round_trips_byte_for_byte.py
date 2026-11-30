"""cbnv-cdk-json-buildspec-round-trips-byte-for-byte."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-cdk-json-buildspec-round-trips-byte-for-byte"
GROUP = "environment-fidelity"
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


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CDK-rendered JSON buildspec (nodejs runtime as an INTEGER) reads back from BatchGetProjects byte
    for byte, with no YAML re-serialisation or reordering, so parsing it still yields nodejs 24.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-json-")
    spec = _cdk_buildspec(24)
    created = _create_project(ctx, name, role, spec)
    assert created["source"]["buildspec"] == spec, (
        f"CreateProject echoed buildspec {created['source']['buildspec']!r}, expected {spec!r}"
    )

    got = cb.batch_get_projects(names=[name])
    assert got["projectsNotFound"] == [], f"projectsNotFound={got['projectsNotFound']!r}"
    assert [p["name"] for p in got["projects"]] == [name], (
        f"BatchGetProjects returned {[p['name'] for p in got['projects']]!r}, expected [{name!r}]"
    )
    source = got["projects"][0]["source"]
    assert source["type"] == "NO_SOURCE", f"source.type={source['type']!r}, expected NO_SOURCE"
    assert source["buildspec"] == spec, (
        f"the stored buildspec changed on the way back: {source['buildspec']!r} != {spec!r}"
    )
    runtime = json.loads(source["buildspec"])["phases"]["install"]["runtime-versions"]
    assert runtime == {"nodejs": 24} and type(runtime["nodejs"]) is int, (
        f"runtime-versions parsed as {runtime!r}; the declared value is the integer 24"
    )
    assert _derive_nodejs(source["buildspec"]) == "24", (
        f"the task's derivation answered {_derive_nodejs(source['buildspec'])!r}, expected '24'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
