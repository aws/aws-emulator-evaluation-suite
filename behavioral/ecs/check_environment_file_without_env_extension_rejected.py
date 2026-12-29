"""environment-file-without-env-extension-rejected."""

from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "environment-file-without-env-extension-rejected"
GROUP = "task-definition-validation"
SERVICES = ["ecs"]

_TAG = "ecs-envfile-extension"


def _error_of(fn) -> tuple[str, str]:
    """The (code, message) fn() is refused with; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"RegisterTaskDefinition accepted the definition: {accepted!r}")


def _undo(fn, missing: str):
    """Teardown calling fn(); only the resource's own not-found code counts as already done."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise

    return go


def _role(ctx, iam, name: str, object_arn: str) -> str:
    """An execution role ECS tasks may assume, allowed to read the one environment object."""
    assume = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "ecs-tasks.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(assume),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN not of the role form; its resource part reads "
        f"{arn.split(':', 5)[-1]!r}")
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": object_arn}]}
    iam.put_role_policy(RoleName=name, PolicyName="env-object", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="env-object"),
                         "NoSuchEntity"))
    return arn


def _family_arns(ecs, family: str, status: str) -> list[str]:
    found: list[str] = []
    for page in ecs.get_paginator("list_task_definitions").paginate(
            familyPrefix=family, status=status):
        found.extend(page["taskDefinitionArns"])
    return found


def _remove_family(ecs, family: str) -> None:
    """Deregister the live revisions, then delete them all; a reported failure raises."""
    for arn in _family_arns(ecs, family, "ACTIVE"):
        ecs.deregister_task_definition(taskDefinition=arn)
    gone = _family_arns(ecs, family, "INACTIVE")
    if gone:
        failures = ecs.delete_task_definitions(taskDefinitions=gone).get("failures", [])
        if failures:
            raise RuntimeError(f"task definitions of {family} were not deleted: {failures!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An environment file must be a .env object: RegisterTaskDefinition refuses the same S3 object
    path ending in .txt with ClientException and mints nothing, while the .env neighbour registers.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/taskdef-envfiles.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    family = ctx.unique_name("sim2real-envext-")
    stem = f"arn:aws:s3:::{family.lower()}-src/app/settings"
    role_arn = _role(ctx, iam, ctx.unique_name("sim2real-envext-role-"), f"{stem}.*")
    # Registration names the image without pulling it.
    image = f"{ctx.account}.dkr.ecr.{ctx.region}.amazonaws.com/{family.lower()}:latest"
    ctx.on_cleanup(lambda: _remove_family(ecs, family))

    def register(object_arn: str) -> dict:
        return ecs.register_task_definition(
            family=family, executionRoleArn=role_arn, requiresCompatibilities=["EC2"],
            networkMode="bridge", tags=[{"key": "sim2real", "value": _TAG}],
            containerDefinitions=[{
                "name": "app", "image": image, "memory": 128, "essential": True,
                "environmentFiles": [{"type": "s3", "value": object_arn}]}])["taskDefinition"]

    refused = _error_of(lambda: register(f"{stem}.txt"))
    expected = ("ClientException",
                "An invalid environment file extension was used. Specify a valid .env file and "
                "try again.")
    assert refused == expected, f"a .txt environment file: got {refused!r}, expected {expected!r}"
    assert _family_arns(ecs, family, "ACTIVE") == [], "the refused register minted a revision"

    accepted = register(f"{stem}.env")
    assert accepted["revision"] == 1, (
        f"the .env neighbour should be the family's first revision, got {accepted['revision']!r}")
    td_arn = accepted["taskDefinitionArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{ctx.region}:{ctx.account}:task-definition/{re.escape(family)}:1",
        td_arn), (f"revision 1's ARN is not of the family's task-definition form; its resource "
                  f"part reads {td_arn.split(':', 5)[-1]!r}")
    read = ecs.describe_task_definition(taskDefinition=td_arn)
    files = read["taskDefinition"]["containerDefinitions"][0].get("environmentFiles")
    assert files == [{"type": "s3", "value": f"{stem}.env"}], (
        f"the registered revision should hold only the .env file, reads {files!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
