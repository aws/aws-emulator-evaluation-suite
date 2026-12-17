"""stack-lookup-of-api-registered-task-definition-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-lookup-of-api-registered-task-definition-rejected"
GROUP = "task-definition-provenance"
SERVICES = ["cloudformation", "ecs"]

# AWS-published base image, pinned by digest; registering a revision never pulls it.
_IMAGE = ("public.ecr.aws/lambda/python:3.12"
          "@sha256:238f6bfd2c1c188aff3955c2f7ceb767fe9da1b3597d84264426a11690fcf2d7")
_STACK_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
                   "DELETE_COMPLETE", "DELETE_FAILED"}


def _container(name: str) -> dict:
    return {"name": name, "image": _IMAGE, "memory": 128, "essential": True,
            "command": ["echo", name]}


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the lookup to be refused, it returned {got!r}")


def _forget_revision(ecs, arn: str, *, deregister: bool) -> None:
    """Delete one task-definition revision, deregistering it first when it is still ACTIVE."""
    if deregister:
        ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures") or []
    if failures:
        raise AssertionError(f"DeleteTaskDefinitions left the revision behind: {failures!r}")


def _drop_stack(cfn, ecs, stack_id: str) -> None:
    """Delete the stack, wait for DELETE_COMPLETE, then purge the revision it deregistered."""
    resources = cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    arns = [r["PhysicalResourceId"] for r in resources
            if r["ResourceType"] == "AWS::ECS::TaskDefinition" and r.get("PhysicalResourceId")]
    cfn.delete_stack(StackName=stack_id)
    status = _stack_status(cfn, stack_id, 600.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")
    for arn in arns:
        _forget_revision(ecs, arn, deregister=False)


def _stack_status(cfn, stack_id: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _STACK_TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f} s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A task definition registered through the ECS API has no CloudFormation stack: a lookup by its
    ARN is refused, while the revision a stack declares maps back to that stack and logical id.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/create-task-definition.html
    """
    ecs = ctx.client("ecs")
    cfn = ctx.client("cloudformation")

    api_family = ctx.unique_name("tdapi-")
    api_arn = ecs.register_task_definition(
        family=api_family, requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[_container("viaapi")],
        tags=[{"key": "check", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=api_arn: _forget_revision(ecs, a, deregister=True))

    stack_family = ctx.unique_name("tdcfn-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Revision": {
                "Type": "AWS::ECS::TaskDefinition",
                "Properties": {
                    "Family": stack_family,
                    "RequiresCompatibilities": ["EC2"],
                    "NetworkMode": "bridge",
                    "ContainerDefinitions": [{
                        "Name": "viastack", "Image": _IMAGE, "Memory": 128, "Essential": True,
                        "Command": ["echo", "viastack"],
                    }],
                },
            },
        },
        "Outputs": {"RevisionArn": {"Value": {"Ref": "Revision"}}},
    }
    stack_name = ctx.unique_name("tdstack-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=json.dumps(template),
        Tags=[{"Key": "check", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _drop_stack(cfn, ecs, s))

    status = _stack_status(cfn, stack_id, 600.0)
    assert status == "CREATE_COMPLETE", f"the task-definition stack ended {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    stack_arn = outputs.get("RevisionArn")
    assert stack_arn, f"stack outputs carry no RevisionArn: {outputs!r}"

    owned = ecs.describe_task_definition(taskDefinition=stack_arn)["taskDefinition"]
    assert (owned["family"], owned["status"]) == (stack_family, "ACTIVE"), (
        f"the stack's revision reads back as family {owned['family']!r} status {owned['status']!r}")
    assert owned["taskDefinitionArn"] == stack_arn, (
        "the ECS read of the stack's Ref returned a different ARN")

    mapped = cfn.describe_stack_resources(PhysicalResourceId=stack_arn)["StackResources"]
    got = [(r["StackId"], r["LogicalResourceId"], r["ResourceType"]) for r in mapped]
    assert got == [(stack_id, "Revision", "AWS::ECS::TaskDefinition")], (
        f"a lookup by the stack-declared revision's ARN returned {got!r}")

    direct = ecs.describe_task_definition(taskDefinition=api_arn)["taskDefinition"]
    assert (direct["family"], direct["status"]) == (api_family, "ACTIVE"), (
        f"the API-registered revision reads back as {direct['family']!r} {direct['status']!r}")

    code, message = _refusal(lambda: cfn.describe_stack_resources(PhysicalResourceId=api_arn))
    assert code == "ValidationError", (
        f"a stack lookup by the API-registered revision's ARN was refused with {code!r}")
    assert (message.startswith("Stack for ") and message.endswith(" does not exist")
            and api_arn in message), (
        "the refusal message is not 'Stack for <the revision ARN> does not exist': "
        f"{len(message)} chars, names the ARN: {api_arn in message}")

    still = ecs.describe_task_definition(taskDefinition=api_arn)["taskDefinition"]
    assert still["status"] == "ACTIVE", (
        f"the refused lookup changed the API-registered revision to {still['status']!r}")
    again = cfn.describe_stack_resources(PhysicalResourceId=stack_arn)["StackResources"]
    assert [r["StackId"] for r in again] == [stack_id], (
        f"the stack-declared revision no longer maps to its stack: {again!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
