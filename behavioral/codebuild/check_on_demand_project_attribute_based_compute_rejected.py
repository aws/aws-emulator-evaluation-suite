"""on-demand-project-attribute-based-compute-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "on-demand-project-attribute-based-compute-rejected"
GROUP = "projects"
SERVICES = ["codebuild"]

_TAG = "abc-on-demand"
_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_BUILDSPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo ready\n"
_ABC_REFUSED = "ATTRIBUTE_BASED_COMPUTE compute type is not available for on-demand project environment"
_CONFIG_REFUSED = "Compute configuration is not available for on-demand project environment"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_role(iam, role):
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _service_role(ctx) -> str:
    """A role CodeBuild may assume, whose inline policy allows only a log write."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-cbabc-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="logs-only", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["logs:PutLogEvents"], "Resource": "*"}],
    }))
    return arn


def _project_args(name, role_arn, environment):
    return {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _BUILDSPEC},
        "artifacts": {"type": "NO_ARTIFACTS"},
        "environment": environment,
        "serviceRole": role_arn,
        "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"}},
        "tags": [{"key": "sim2real", "value": _TAG}],
    }


def _create_once_role_trusted(cb, args):
    """CreateProject, waiting out a new role's trust propagation with a bounded retry."""
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; this retry is the wait.
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An on-demand project is refused ATTRIBUTE_BASED_COMPUTE, with or without a
    computeConfiguration, on create and on update; nothing is created and the project is unchanged.
    """
    cb = ctx.client("codebuild")
    role_arn = _service_role(ctx)
    control = ctx.unique_name("sim2real-cbabc-ok-")
    refused = ctx.unique_name("sim2real-cbabc-no-")
    small = {"type": "LINUX_CONTAINER", "image": _IMAGE, "computeType": "BUILD_GENERAL1_SMALL"}
    abc = {**small, "computeType": "ATTRIBUTE_BASED_COMPUTE"}
    abc_cfg = {**abc, "computeConfiguration": {"vCpu": 2, "memory": 4, "machineType": "GENERAL"}}

    made = _create_once_role_trusted(cb, _project_args(control, role_arn, small))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=control), "ResourceNotFoundException"))
    assert made["environment"]["computeType"] == "BUILD_GENERAL1_SMALL", (
        f"control project computeType is {made['environment'].get('computeType')!r}"
    )

    got = _error(lambda: cb.create_project(**_project_args(refused, role_arn, abc)))
    # A wrongly accepted create leaves a project behind; delete it.
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=refused), "ResourceNotFoundException"))
    assert got == ("InvalidInputException", _ABC_REFUSED), f"create without configuration: {got!r}"

    got_cfg = _error(lambda: cb.create_project(**_project_args(refused, role_arn, abc_cfg)))
    assert got_cfg == ("InvalidInputException", _CONFIG_REFUSED), (
        f"create with a computeConfiguration: {got_cfg!r}"
    )

    got_update = _error(lambda: cb.update_project(name=control, environment=abc))
    assert got_update == ("InvalidInputException", _ABC_REFUSED), f"update refusal: {got_update!r}"

    read = cb.batch_get_projects(names=[control, refused])
    assert read["projectsNotFound"] == [refused], (
        f"projectsNotFound was {read['projectsNotFound']!r}, expected only the refused name"
    )
    found = {p["name"]: p["environment"] for p in read["projects"]}
    assert set(found) == {control}, f"BatchGetProjects found {sorted(found)!r}, expected the control"
    env = found[control]
    assert (env["computeType"], "computeConfiguration" in env) == ("BUILD_GENERAL1_SMALL", False), (
        f"the refused update changed the control's environment to {env!r}"
    )

    cb.update_project(name=control, environment={**small, "computeType": "BUILD_GENERAL1_MEDIUM"})
    after = cb.batch_get_projects(names=[control])["projects"][0]["environment"]["computeType"]
    assert after == "BUILD_GENERAL1_MEDIUM", f"a legal compute update left computeType {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
