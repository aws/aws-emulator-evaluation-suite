"""fargate-required-task-definition-with-ipc-mode-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-required-task-definition-with-ipc-mode-rejected"
GROUP = "launch-type-compatibility"
SERVICES = ["ecs"]


def _rejection(fn):
    """(code, message) ``fn`` was refused with; an accepted call raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request should have been refused, it returned {out!r}")


def _remove(ecs, arn: str):
    """Deregister and delete a revision this check registered."""

    def undo() -> None:
        status = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]["status"]
        if status == "ACTIVE":
            ecs.deregister_task_definition(taskDefinition=arn)
        if status != "DELETE_IN_PROGRESS":
            ecs.delete_task_definitions(taskDefinitions=[arn])

    return undo


def _retire_active(ecs, family: str):
    """Cleanup for a revision a refused request should never have kept: retire any active one."""

    def undo() -> None:
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status="ACTIVE"):
            for arn in page["taskDefinitionArns"]:
                if arn.split("/")[-1].rsplit(":", 1)[0] == family:
                    ecs.deregister_task_definition(taskDefinition=arn)
                    ecs.delete_task_definitions(taskDefinitions=[arn])

    return undo


def _execution_role(ctx, iam, name: str) -> str:
    """A role ECS tasks may assume to pull from this account's ECR, deleted after the revisions."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "ecs-tasks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    pull = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="pull", PolicyDocument=json.dumps(pull))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="pull"), "NoSuchEntity"))
    return arn


def _gone(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A task definition that requires FARGATE is refused when it sets ipcMode, which Fargate does not
    support, and registers nothing; the same definition without ipcMode registers as revision 1.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-fg-ipc-")
    role_arn = _execution_role(ctx, ctx.client("iam"), family)
    base = {
        "family": family,
        "networkMode": "awsvpc",
        "requiresCompatibilities": ["FARGATE"],
        "cpu": "256",
        "memory": "512",
        "executionRoleArn": role_arn,
        "containerDefinitions": [{
            "name": "job",
            "image": f"{ctx.account}.dkr.ecr.{ctx.region}.amazonaws.com/{family}:v1",
            "essential": True,
        }],
        "tags": [{"key": "sim2real", "value": CHECK}],
    }

    # The one break, sent first so a revision it kept would take number 1.
    ctx.on_cleanup(_retire_active(ecs, family))
    got = _rejection(lambda: ecs.register_task_definition(ipcMode="task", **base))
    expected = ("ClientException", "Fargate compatible task definitions do not support ipcMode")
    assert got == expected, f"a FARGATE definition with ipcMode=task answered {got!r}, expected {expected!r}"

    # The legal neighbour: identical but for ipcMode.
    plain = ecs.register_task_definition(**base)["taskDefinition"]
    ctx.on_cleanup(_remove(ecs, plain["taskDefinitionArn"]))
    assert plain["revision"] == 1, (
        f"the definition without ipcMode registered as revision {plain['revision']!r}, expected 1"
    )
    assert "FARGATE" in plain.get("compatibilities", []), (
        f"the accepted revision lists compatibilities {plain.get('compatibilities')!r}"
    )

    left = ctx.time_left()
    left = 120.0 if left is None else left
    stop_at = time.monotonic() + max(5.0, min(60.0, left - 60.0))
    while True:
        listed = []
        for status in ("ACTIVE", "INACTIVE"):
            for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family, status=status):
                listed.extend(a for a in page["taskDefinitionArns"] if a.split("/")[-1].rsplit(":", 1)[0] == family)
        if plain["taskDefinitionArn"] in listed:
            break
        if time.monotonic() > stop_at:
            raise AssertionError(f"the accepted revision never listed; the family lists {listed!r}")
        time.sleep(1.0)
    assert listed == [plain["taskDefinitionArn"]], (
        f"the family lists {len(listed)} revision(s), expected only the accepted one: {listed!r}"
    )

    back = ecs.describe_task_definition(taskDefinition=f"{family}:1")["taskDefinition"]
    assert "ipcMode" not in back, f"the accepted revision reads back ipcMode {back.get('ipcMode')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
