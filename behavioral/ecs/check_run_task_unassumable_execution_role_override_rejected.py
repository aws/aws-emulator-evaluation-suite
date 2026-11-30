"""run-task-unassumable-execution-role-override-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-unassumable-execution-role-override-rejected"
GROUP = "task-launch"
SERVICES = ["ecs"]

_IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2023"
_LABEL = "run-task-exec-role-override"
_EXEC_POLICY = "AmazonECSTaskExecutionRolePolicy"


def _exec_policy_document(ctx) -> str:
    """The statements of the AWS-managed AmazonECSTaskExecutionRolePolicy policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ecr:GetAuthorizationToken",
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:GetDownloadUrlForLayer",
                    "ecr:BatchGetImage",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents"
                ],
                "Resource": "*"
            }
        ]
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(fn, *, attempts: int = 8) -> None:
    """Run ``fn`` until a released ENI stops holding the resource (DependencyViolation)."""
    delay = 2.0
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _public_subnet(ctx, ec2) -> dict:
    """An awsvpc configuration on a VPC of the check's own with an internet route and no ingress."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": _LABEL}]}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the Region reported no available availability zone"
    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    gateway = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.83.4.0/24", AvailabilityZone=zones[-1],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet)))
    routes = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=routes),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=routes, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    link = ec2.associate_route_table(RouteTableId=routes, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=link),
                             "InvalidAssociationID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xrole-sg-"), Description="sim2real egress only",
        VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=sg)))
    return {"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [sg],
                                    "assignPublicIp": "ENABLED"}}


def _execution_role(ctx, iam) -> str:
    """A role ecs-tasks may assume, carrying the task execution actions as an inline policy."""
    name = ctx.unique_name("sim2real-xrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _LABEL}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_EXEC_POLICY,
                        PolicyDocument=_exec_policy_document(ctx))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_EXEC_POLICY),
                             "NoSuchEntity"))
    return arn


def _stop_and_wait(ecs, cluster: str, started: list[str]) -> None:
    """Stop every task the check started and wait until each one is STOPPED."""
    for arn in started:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real cleanup")
    if started:
        ecs.get_waiter("tasks_stopped").wait(
            cluster=cluster, tasks=started, WaiterConfig={"Delay": 2, "MaxAttempts": 120})


def _tasks(ecs, cluster: str) -> set[str]:
    found = set()
    for status in ("RUNNING", "STOPPED"):
        pages = ecs.get_paginator("list_tasks").paginate(cluster=cluster, desiredStatus=status)
        found |= {arn for page in pages for arn in page["taskArns"]}
    return found


def _run_once_role_is_assumable(ecs, request: dict, role_arn: str) -> dict:
    """RunTask with the role override, retrying only while a new role is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return ecs.run_task(**request, overrides={"executionRoleArn": role_arn})
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClientException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """An executionRoleArn override naming a role that does not exist is refused ClientException
    and starts no task; the same override naming an assumable role runs the task with it.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html
    """
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    network = _public_subnet(ctx, ctx.client("ec2"))
    role_arn = _execution_role(ctx, iam)

    cluster = ctx.unique_name("sim2real-xrole-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": _LABEL}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))
    definition = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-xrole-"), networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], cpu="256", memory="512",
        tags=[{"key": "sim2real", "value": _LABEL}],
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "command": ["sleep", "300"]}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[definition]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=definition))

    started: list[str] = []
    ctx.on_cleanup(lambda: _stop_and_wait(ecs, cluster, started))
    request = dict(cluster=cluster, taskDefinition=definition, launchType="FARGATE",
                   networkConfiguration=network)

    absent_role = f"arn:aws:iam::{ctx.account}:role/{ctx.unique_name('sim2real-xrole-none-')}"
    try:
        accepted = ecs.run_task(**request, overrides={"executionRoleArn": absent_role})
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        started.extend(t["taskArn"] for t in accepted["tasks"])
        raise AssertionError(f"RunTask accepted a role that does not exist: {accepted!r}")
    assert got == ("ClientException",
                   f"ECS was unable to assume the role '{absent_role}' that was provided for this "
                   "task. Please verify that the role being passed has the proper trust "
                   "relationship and permissions and that your IAM user has permissions to pass "
                   "this role."), f"the absent execution role override answered {got!r}"
    assert _tasks(ecs, cluster) == set(), "the refused RunTask left a task on the cluster"

    ran = _run_once_role_is_assumable(ecs, request, role_arn)
    started.extend(t["taskArn"] for t in ran["tasks"])
    assert ran["failures"] == [] and len(ran["tasks"]) == 1, (
        f"the assumable role override answered failures {ran['failures']!r}, "
        f"{len(ran['tasks'])} task(s)")
    task_arn = ran["tasks"][0]["taskArn"]
    described = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"]
    assert len(described) == 1, f"DescribeTasks returned {len(described)} task(s) for the new task"
    override = described[0]["overrides"].get("executionRoleArn")
    assert override == role_arn, f"the task records executionRoleArn override {override!r}"
    deadline = time.monotonic() + 60
    while task_arn not in _tasks(ecs, cluster):
        assert time.monotonic() < deadline, "ListTasks never showed the task the override started"
        time.sleep(2)
    assert _tasks(ecs, cluster) == {task_arn}, "the cluster holds a task besides the one started"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
