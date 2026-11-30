"""cfn-task-definition-container-dependency-condition-deploys."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-task-definition-container-dependency-condition-deploys"
GROUP = "deploy-cfn-task-definition"
SERVICES = ["cloudformation", "ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023-minimal"


def _template(family: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"TaskDef": {"Type": "AWS::ECS::TaskDefinition", "Properties": {
            "Family": family,
            "ContainerDefinitions": [
                {"Name": "init", "Image": _IMAGE, "Memory": 64, "Essential": False,
                 "Command": ["sh", "-c", "exit 0"]},
                {"Name": "app", "Image": _IMAGE, "Memory": 64, "Essential": True,
                 "Command": ["sleep", "60"],
                 "DependsOn": [{"ContainerName": "init", "Condition": "COMPLETE"}]},
            ],
        }}},
        "Outputs": {"TaskDefArn": {"Value": {"Ref": "TaskDef"}}},
    })


def _delete_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack} ended DELETE_FAILED")
        time.sleep(5)
    raise AssertionError(f"stack {stack} not deleted within 300s")


def _purge_task_definition(ecs, arn: str) -> None:
    """Deregister the revision if CFN has not already done so, then purge it so no INACTIVE
    revision outlives the stack it came from; an already-gone revision is fine."""
    try:
        described = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    if described["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise RuntimeError(f"task definition {arn} purge failed: {failures}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::ECS::TaskDefinition whose container DependsOn carries Condition COMPLETE deploys,
    and the registered revision keeps that startup dependency.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-ecs-taskdefinition-containerdependency.html
    """
    cfn = ctx.client("cloudformation")
    ecs = ctx.client("ecs")
    stack = ctx.unique_name("sim2real-behav-cfn-ecsdep-")

    try:
        cfn.create_stack(StackName=stack, TemplateBody=_template(stack))
    except ClientError as exc:
        raise AssertionError(f"CreateStack refused the template: {exc.response['Error']!r}") from exc
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    deadline = time.monotonic() + 300
    while True:
        st = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not st["StackStatus"].endswith("_IN_PROGRESS") or time.monotonic() > deadline:
            break
        time.sleep(5)
    assert st["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {st['StackStatus']!r} ({st.get('StackStatusReason')!r})"
    )
    arn = {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}["TaskDefArn"]
    ctx.on_cleanup(lambda: _purge_task_definition(ecs, arn))
    td = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
    app = next(c for c in td["containerDefinitions"] if c["name"] == "app")
    assert app.get("dependsOn") == [{"containerName": "init", "condition": "COMPLETE"}], (
        f"the registered app container carries dependsOn {app.get('dependsOn')!r}"
    )
    assert td["family"] == stack, f"family {td['family']!r}, expected {stack!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
