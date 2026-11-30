"""cbnv-cli-query-on-batch-get-projects-matches-the-sdk-buildspec."""
from __future__ import annotations

import json
import subprocess
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cbnv-cli-query-on-batch-get-projects-matches-the-sdk-buildspec"
GROUP = "representation"
SERVICES = ["codebuild"]

#: CDK `LinuxBuildImage.AMAZON_LINUX_2_5`.
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild (IAM propagation).
_ROLE_DEADLINE_S = 90


def _cdk_buildspec(nodejs) -> str:
    """The inline buildspec as CDK `BuildSpec.fromObject` renders it: JSON (not YAML), indent 2.

    The runtime version is an INTEGER, as a stack declaring `nodejs: 24` stores it.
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
    """Parse the stored buildspec and return the nodejs runtime as text.

    Rendered with `str`, so an integer 24 and a string "24" both answer "24".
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
    """NO_SOURCE + inline buildspec, NO_ARTIFACTS, small AL2 5.0 project kwargs."""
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
    """The CLI read `--query projects[0].source.buildspec --output text` returns the same document
    the SDK does, and parsing it answers 24; the CLI projection runs over the service's JSON, so a
    response that nests or escapes the buildspec differently breaks it.
    """
    require_tools("aws")
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-cli-")
    spec = _cdk_buildspec(24)
    _create_project(ctx, name, role, spec)
    sdk = cb.batch_get_projects(names=[name])["projects"][0]["source"]["buildspec"]

    r = subprocess.run(
        ["aws", "codebuild", "batch-get-projects", "--names", name, "--region", ctx.region,
         "--query", "projects[0].source.buildspec", "--output", "text"],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
    )
    assert r.returncode == 0, f"aws codebuild batch-get-projects exited {r.returncode}: {r.stderr[-400:]!r}"
    cli = r.stdout[:-1] if r.stdout.endswith("\n") else r.stdout
    assert cli == sdk == spec, (
        f"CLI text {cli!r} / SDK {sdk!r} / declared {spec!r} disagree"
    )
    assert _derive_nodejs(cli) == "24", f"the CLI route derived {_derive_nodejs(cli)!r}, expected '24'"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
