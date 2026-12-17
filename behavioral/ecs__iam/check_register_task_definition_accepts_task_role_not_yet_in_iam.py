"""register-task-definition-accepts-task-role-not-yet-in-iam."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-task-definition-accepts-task-role-not-yet-in-iam"
GROUP = "iam-roles"
SERVICES = ["ecs", "iam"]

_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux"
          "@sha256:8fc67cade8ce6958c944f6e6883efc4122a95ee0094c30ff925ac9621c0fcabb")
_IAM_TAGS = [{"Key": "sim2real", "Value": "ecs-task-role-later"}]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the refused call; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_family(ecs, family: str) -> None:
    arns = ecs.list_task_definitions(familyPrefix=family, status="ACTIVE")["taskDefinitionArns"]
    for arn in arns:
        ecs.deregister_task_definition(taskDefinition=arn)
    inactive = ecs.list_task_definitions(familyPrefix=family, status="INACTIVE")["taskDefinitionArns"]
    if inactive:
        ecs.delete_task_definitions(taskDefinitions=inactive)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ECS registers a task definition whose task role ARN names a role IAM does not hold yet; the
    stored revision keeps that ARN unchanged, and it resolves once IAM creates the role.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-xsvc-task-role-")
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role}"
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    code, message = _refusal(lambda: iam.get_role(RoleName=role))
    message = message or ""
    assert code == "NoSuchEntity" and role in message, (
        f"reading the role before it exists was answered {(code, message)!r}")
    assert message.startswith("The role with name ") and message.endswith(" cannot be found."), (
        f"the refusal reads {message!r}")

    family = ctx.unique_name("sim2real-xsvc-task-role-td-")
    ctx.on_cleanup(lambda: _drop_family(ecs, family))
    registered = ecs.register_task_definition(
        family=family, taskRoleArn=role_arn, tags=[{"key": "sim2real", "value": "ecs-task-role-later"}],
        containerDefinitions=[{"name": "app", "image": _IMAGE, "memory": 128, "essential": True}],
    )["taskDefinition"]
    assert registered["taskRoleArn"] == role_arn, "the registered revision names another task role"
    assert registered["revision"] == 1, f"a new family started at revision {registered['revision']!r}"
    td_arn = registered["taskDefinitionArn"]

    stored = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]
    assert (stored["status"], stored["taskRoleArn"]) == ("ACTIVE", role_arn), (
        f"the stored revision reads {stored['status']!r} with a different task role")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    created = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_IAM_TAGS)
    assert created["Role"]["Arn"] == role_arn, "IAM minted a different ARN than the one ECS stored"

    after = ecs.describe_task_definition(taskDefinition=f"{family}:1")["taskDefinition"]
    assert (after["taskDefinitionArn"], after["taskRoleArn"]) == (td_arn, role_arn), (
        "creating the role changed the stored revision")
    listed = ecs.list_task_definitions(familyPrefix=family, status="ACTIVE")["taskDefinitionArns"]
    assert listed == [td_arn], f"the family holds {len(listed)} active revision(s), expected exactly one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
