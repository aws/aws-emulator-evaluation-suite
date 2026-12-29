"""container-environment-files-beyond-ten-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "container-environment-files-beyond-ten-rejected"
GROUP = "task-definition-validation"
SERVICES = ["ecs"]

_LIMIT = 10
_MARK = [{"key": "sim2real", "value": "ecs-envfile-bound"}]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the register was accepted, expected a refusal: {answer!r}")


def _files(bucket: str, count: int) -> list[dict]:
    return [{"type": "s3", "value": f"arn:aws:s3:::{bucket}/settings/part-{i:02d}.env"}
            for i in range(count)]


def _definition(family: str, image: str, role_arn: str, files: list[dict]) -> dict:
    return {
        "family": family,
        "executionRoleArn": role_arn,
        "requiresCompatibilities": ["EC2"],
        "networkMode": "bridge",
        "containerDefinitions": [{
            "name": "worker", "image": image, "memory": 128,
            "essential": True, "environmentFiles": files,
        }],
        "tags": _MARK,
    }


def _execution_role(ctx, iam, name: str, bucket: str) -> str:
    """A task execution role that may read the environment files under the bucket's prefix."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "ecs-envfile-bound"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned a role ARN not of the form arn:<partition>:iam::<account>:role/"
        f"<name>; its resource part reads {arn.split(':', 5)[-1]!r}")
    read = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": f"arn:aws:s3:::{bucket}/settings/*"},
        {"Effect": "Allow", "Action": "s3:GetBucketLocation",
         "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="read-env-files", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="read-env-files"), "NoSuchEntity"))
    return arn


def _teardown(undo, *not_found: str):
    """A cleanup running undo() that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settled(ctx, read, arns: set[str], budget_s: float = 60.0) -> list[str]:
    """Read the family's list until it shows every registered revision; raise past the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else max(5.0, min(budget_s, left - 30)))
    while True:
        seen = read()
        if arns <= set(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the family list never showed revisions 1 and 2: {seen!r}")
        time.sleep(1.0)


def _revisions(ecs, family: str, status: str) -> list[str]:
    arns: list[str] = []
    for page in ecs.get_paginator("list_task_definitions").paginate(
            familyPrefix=family, status=status):
        arns.extend(page["taskDefinitionArns"])
    return arns


def _drop_family(ecs, family: str) -> None:
    """Deregister and delete every revision of the family; a delete failure raises."""
    for arn in _revisions(ecs, family, "ACTIVE"):
        ecs.deregister_task_definition(taskDefinition=arn)
    every = _revisions(ecs, family, "INACTIVE")
    if every:
        failed = ecs.delete_task_definitions(taskDefinitions=every).get("failures", [])
        if failed:
            raise RuntimeError(f"deleting the revisions of {family} failed: {failed!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A container definition holds at most ten environment files: ten register and read back in
    order, an eleventh makes RegisterTaskDefinition refuse with ClientException and mint nothing.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/taskdef-envfiles.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    family = ctx.unique_name("sim2real-envfiles-")
    bucket = ctx.unique_name("sim2real-envsrc-").lower()
    # The image is named only; registering a task definition never pulls it.
    image = f"{ctx.account}.dkr.ecr.{ctx.region}.amazonaws.com/{family.lower()}:1"
    role_arn = _execution_role(ctx, iam, ctx.unique_name("sim2real-envfiles-exec-"), bucket)
    ctx.on_cleanup(lambda: _drop_family(ecs, family))

    at_limit = _files(bucket, _LIMIT)
    made = ecs.register_task_definition(
        **_definition(family, image, role_arn, at_limit))["taskDefinition"]
    assert made["revision"] == 1, f"ten files should mint revision 1, got {made['revision']!r}"
    first = made["taskDefinitionArn"]
    shape = rf"arn:[^:]+:ecs:{ctx.region}:{ctx.account}:task-definition/{re.escape(family)}:"
    assert re.fullmatch(shape + "1", first), (
        f"revision 1's ARN is not arn:<partition>:ecs:<region>:<account>:task-definition/"
        f"<family>:1; its resource part reads {first.split(':', 5)[-1]!r}")

    over = _files(bucket, _LIMIT + 1)
    got = _refusal(
        lambda: ecs.register_task_definition(**_definition(family, image, role_arn, over)))
    want = ("ClientException", "The maximum number of environment files was exceeded. "
            "Specify ten or less and try again.")
    assert got == want, f"eleven environment files: got {got!r}, expected {want!r}"

    # The refused register took no revision number: the next accepted one is revision 2.
    again = ecs.register_task_definition(
        **_definition(family, image, role_arn, at_limit))["taskDefinition"]
    second = again["taskDefinitionArn"]
    assert again["revision"] == 2, (
        f"the register after the refusal should mint revision 2, got {again['revision']!r}")
    assert re.fullmatch(shape + "2", second), (
        f"revision 2's ARN is not of the family's task-definition form; its resource part "
        f"reads {second.split(':', 5)[-1]!r}")

    active = _settled(ctx, lambda: _revisions(ecs, family, "ACTIVE"), {first, second})
    assert active == [first, second], (
        f"the family must hold only revisions 1 and 2, lists {len(active)} "
        f"revision(s): {[a.rsplit(':', 1)[-1] for a in active]!r}")
    read = ecs.describe_task_definition(taskDefinition=f"{family}:1")["taskDefinition"]
    kept = read["containerDefinitions"][0].get("environmentFiles")
    assert kept == at_limit, f"revision 1 should keep the ten files in order, reads {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
