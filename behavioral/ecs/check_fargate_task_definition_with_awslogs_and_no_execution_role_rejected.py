"""fargate-task-definition-with-awslogs-and-no-execution-role-rejected."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "fargate-task-definition-with-awslogs-and-no-execution-role-rejected"
GROUP = "task-definition"
SERVICES = ["ecs"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FARGATE task definition whose container logs via awslogs but declares no execution role is
    refused with ClientException and registers no revision; the identical pairing with an execution
    role registers, so the refusal is about the pairing of the two fields, not either alone.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-flint-motion-")
    log = {"logDriver": "awslogs", "options": {
        "awslogs-group": ctx.unique_name("sim2real-flint-logs-"), "awslogs-region": ctx.region,
        "awslogs-stream-prefix": "HLSProcess/container"}}
    common = {"family": family, "requiresCompatibilities": ["FARGATE"], "networkMode": "awsvpc",
              "cpu": "256", "memory": "512"}
    ctx.on_cleanup(_deregister_family(ctx, family))
    got = _error(lambda: ecs.register_task_definition(
        containerDefinitions=[dict(_container(), logConfiguration=log)], **common))
    expected_message = (
        "Fargate requires task definition to have execution role ARN to support log driver awslogs."
    )
    assert got == ("ClientException", expected_message), (
        f"awslogs on FARGATE without an execution role should be refused ClientException "
        f"{expected_message!r}, got {got!r}"
    )
    listed = ecs.list_task_definitions(familyPrefix=family)["taskDefinitionArns"]
    assert listed == [], f"the refused registration left revisions behind: {listed!r}"

    bare = ecs.register_task_definition(containerDefinitions=[_container()], **common)
    assert bare["taskDefinition"]["revision"] == 1, f"without awslogs it should register: {bare!r}"

    iam = ctx.client("iam")
    role = f"{family}-exec"[:64]
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
             "Principal": {"Service": "ecs-tasks.amazonaws.com"}}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Description="sim2real ecs execution role",
                          Tags=[{"Key": "sim2real", "Value": "fargate-awslogs-no-exec-role"}])[
        "Role"]["Arn"]
    ctx.on_cleanup(lambda: ctx.client("iam").delete_role(RoleName=role))
    paired = ecs.register_task_definition(
        executionRoleArn=arn, containerDefinitions=[dict(_container(), logConfiguration=log)],
        **common)["taskDefinition"]
    assert (paired["revision"], paired.get("executionRoleArn")) == (2, arn), (
        f"with an execution role the awslogs definition should register revision 2, got "
        f"{(paired.get('revision'), paired.get('executionRoleArn'))!r}"
    )


_IMAGE = "public.ecr.aws/aws-cli/aws-cli:latest"


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; RAISES when the call succeeds, never returns a sentinel."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _container(name: str = "HLSProcess") -> dict:
    return {"name": name, "image": _IMAGE, "essential": True, "cpu": 256, "memory": 512}


def _deregister_family(ctx, family: str):
    """Deregister then delete every revision of `family`; a failed delete raises, collected first."""
    def _go():
        from botocore.exceptions import ClientError

        ecs = ctx.client("ecs")
        arns = []
        for status in ("ACTIVE", "INACTIVE"):
            for page in ecs.get_paginator("list_task_definitions").paginate(
                    familyPrefix=family, status=status):
                arns.extend(page.get("taskDefinitionArns", []))
        failures = []
        for arn in arns:
            try:
                ecs.deregister_task_definition(taskDefinition=arn)
            except ClientError as exc:
                failures.append((arn, exc))
        if failures:
            raise AssertionError(f"failed to deregister task definitions in family {family}: {failures!r}")
        if arns:
            ecs.delete_task_definitions(taskDefinitions=arns[:10])
    return _go


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
