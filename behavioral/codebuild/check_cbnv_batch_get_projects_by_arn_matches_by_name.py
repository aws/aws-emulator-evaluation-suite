"""cbnv-batch-get-projects-by-arn-matches-by-name."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-batch-get-projects-by-arn-matches-by-name"
GROUP = "representation"
SERVICES = ["codebuild"]

#: The Amazon Linux 2 standard 5.0 build image (CDK `LinuxBuildImage.AMAZON_LINUX_2_5`).
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild. Real AWS only: an
#: emulator has no propagation delay, so a refusal there is the answer, not a race.
_ROLE_DEADLINE_S = 90


def _cdk_buildspec(nodejs) -> str:
    """The inline buildspec exactly as CDK `BuildSpec.fromObject` renders it: JSON, indent 2.

    This is the byte shape a CDK stack stores in `source.buildspec` -- a JSON document, not
    YAML -- with the runtime version an INTEGER when the stack declares `nodejs: 24`.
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
    """Parse the stored buildspec document and walk to the nodejs runtime version.

    `json.load(...)["phases"]["install"]["runtime-versions"]["nodejs"]` rendered as a string, so
    an integer 24 and a string "24" both answer "24".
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
    """BatchGetProjects addressed by the project ARN returns the same project, ARN and source as
    addressed by name, with the stored buildspec's nodejs runtime 24: either handle reaches the
    identical record."""
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-arn-")
    arn = _create_project(ctx, name, role, _cdk_buildspec(24))["arn"]
    assert arn.endswith(f":project/{name}"), f"project ARN {arn!r} does not end in :project/{name}"

    by_name = cb.batch_get_projects(names=[name])
    by_arn = cb.batch_get_projects(names=[arn])
    assert by_arn["projectsNotFound"] == [], (
        f"the project's own ARN was reported not found: {by_arn['projectsNotFound']!r}"
    )
    assert [p["name"] for p in by_arn["projects"]] == [name], (
        f"by ARN returned {[p['name'] for p in by_arn['projects']]!r}, expected [{name!r}]"
    )
    a, n = by_arn["projects"][0], by_name["projects"][0]
    assert (a["arn"], a["source"]) == (n["arn"], n["source"]), (
        f"the two handles resolved to different records: by ARN {(a['arn'], a['source'])!r}, "
        f"by name {(n['arn'], n['source'])!r}"
    )
    assert _derive_nodejs(a["source"]["buildspec"]) == "24", (
        f"derivation via the ARN handle answered {_derive_nodejs(a['source']['buildspec'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
