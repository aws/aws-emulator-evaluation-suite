"""cbnv-batch-get-projects-over-one-hundred-names-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError
from behavioral_harness import tags

CHECK = "cbnv-batch-get-projects-over-one-hundred-names-rejected"
GROUP = "negative-classes"
SERVICES = ["codebuild"]

#: CDK `LinuxBuildImage.AMAZON_LINUX_2_5`.
_IMAGE = "aws/codebuild/amazonlinux2-x86_64-standard:5.0"

#: Retry window for a freshly created role to become assumable by CodeBuild.
_ROLE_DEADLINE_S = 90


def _cdk_buildspec(nodejs) -> str:
    """The inline buildspec exactly as CDK `BuildSpec.fromObject` renders it: JSON, indent 2,
    not YAML, with the runtime version an INTEGER as in `nodejs: 24`.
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


def _error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """BatchGetProjects with 101 names is InvalidInputException; with exactly 100 it answers, finding
    the one real project and reporting the 99 others in projectsNotFound.
    """
    cb = ctx.client("codebuild")
    role = _service_role(ctx)
    name = ctx.unique_name("sim2real-cbnv-lim-")
    _create_project(ctx, name, role, _cdk_buildspec(24))
    absent = [f"{name}-absent-{i}" for i in range(100)]

    # The 100-name limit is the service's, not the model's: the SDK sends 101 unchecked.
    names = [name] + absent
    code, message = _error(lambda: cb.batch_get_projects(names=names))
    expected = (f"The maximum length of input resource list is 100 but input list with size "
                f"{len(names)} is found.")
    assert (code, message) == ("InvalidInputException", expected), (
        f"101 names returned {code!r}: {message!r}, expected InvalidInputException {expected!r}"
    )
    got = cb.batch_get_projects(names=[name] + absent[:99])
    assert [p["name"] for p in got["projects"]] == [name], (
        f"100 names found {[p['name'] for p in got['projects']]!r}, expected [{name!r}]"
    )
    assert sorted(got["projectsNotFound"]) == sorted(absent[:99]), (
        f"projectsNotFound has {len(got['projectsNotFound'])} names, expected the 99 absent ones"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
