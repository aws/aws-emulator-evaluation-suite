"""start-task-places-a-fargate-only-revision-on-an-ec2-container-instance."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-task-places-a-fargate-only-revision-on-an-ec2-container-instance"
GROUP = "launch-compatibility"
SERVICES = ["ecs"]

_BUDGET_S = 1200
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_INSTANCE_TYPE = "t3.micro"
_AGENT_PERMISSIONS = [
    "ecs:RegisterContainerInstance",
    "ecs:DeregisterContainerInstance",
    "ecs:DiscoverPollEndpoint",
    "ecs:Poll",
    "ecs:StartTelemetrySession",
    "ecs:SubmitContainerStateChange",
    "ecs:SubmitTaskStateChange",
    "ecs:SubmitAttachmentStateChanges",
    "ecs:UpdateContainerInstancesState",
    "ecs:TagResource",
]


def _shaped(pattern: str, value, what: str) -> str:
    """``value`` once it matches ``pattern`` in full."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"unexpected {what}: {value!r}"
    return value


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(ctx, read, done, *, cap_s: float, what: str):
    """Read until ``done(value)`` holds, within ``cap_s`` trimmed to the time left."""
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + budget
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _retry_delete(delete, busy: str, *gone: str) -> None:
    """Run ``delete`` until it succeeds, backing off while ``busy`` says a dependant remains."""
    for attempt in range(9):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code != busy or attempt == 8:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _public_subnet(ctx, ec2, ec2_tags) -> str:
    """A subnet with an internet-gateway route, in a zone offering the instance type."""
    vpc = ec2.create_vpc(
        CidrBlock="10.83.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": ec2_tags}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        lambda v=vpc: _retry_delete(
            lambda: ec2.delete_vpc(VpcId=v), "DependencyViolation", "InvalidVpcID.NotFound"
        )
    )
    _shaped(r"vpc-[0-9a-f]{8,17}", vpc, "VPC id")
    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": ec2_tags}]
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda g=igw: ec2.delete_internet_gateway(InternetGatewayId=g),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    _shaped(r"igw-[0-9a-f]{8,17}", igw, "internet gateway id")
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(
        lambda g=igw, v=vpc: _retry_delete(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=g, VpcId=v),
            "DependencyViolation",
            "Gateway.NotAttached",
            "InvalidInternetGatewayID.NotFound",
        )
    )
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings {sorted(offered)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.83.4.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": ec2_tags}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        lambda s=subnet: _retry_delete(
            lambda: ec2.delete_subnet(SubnetId=s), "DependencyViolation", "InvalidSubnetID.NotFound"
        )
    )
    _shaped(r"subnet-[0-9a-f]{8,17}", subnet, "subnet id")
    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": ec2_tags}]
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(
            lambda t=table: ec2.delete_route_table(RouteTableId=t), "InvalidRouteTableID.NotFound"
        )
    )
    _shaped(r"rtb-[0-9a-f]{8,17}", table, "route table id")
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    association = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda a=association: ec2.disassociate_route_table(AssociationId=a),
            "InvalidAssociationID.NotFound",
        )
    )
    _shaped(r"rtbassoc-[0-9a-f]{8,17}", association, "route table association id")
    return subnet


def _agent_profile(ctx, iam) -> str:
    """An instance profile whose role may make only the container agent's calls."""
    name = ctx.unique_name("sim2real-st-agent-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _AGENT_PERMISSIONS, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="container-agent"),
            "NoSuchEntity",
        )
    )
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda n=name: iam.delete_instance_profile(InstanceProfileName=n), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(
            lambda n=name: iam.remove_role_from_instance_profile(InstanceProfileName=n, RoleName=n),
            "NoSuchEntity",
        )
    )
    return name


def _register(ecs, family: str, compat: list[str]) -> str:
    """Register an awsvpc revision of ``family`` declaring ``compat``; return its ARN."""
    return ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=compat,
        cpu="256",
        memory="512",
        containerDefinitions=[
            {"name": "worker", "image": _IMAGE, "essential": True, "command": ["true"]}
        ],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]


def _drop_task_definition(ecs, arn: str) -> None:
    """Deregister then delete one revision."""
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _terminate(ctx, ec2, instance_id: str) -> None:
    """Terminate the instance and wait until EC2 reports it terminated."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(
        ctx,
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0][
            "State"
        ]["Name"],
        lambda state: state == "terminated",
        cap_s=240,
        what=f"instance {instance_id} terminated",
    )


def _stop_and_wait(ctx, ecs, cluster: str, task_arn: str) -> None:
    """Stop the task if it still runs and wait until it is STOPPED."""
    ecs.stop_task(cluster=cluster, task=task_arn)
    _wait_for(
        ctx,
        lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]["lastStatus"],
        lambda status: status == "STOPPED",
        cap_s=180,
        what=f"task {task_arn} stopped",
    )


def _tasks_started_by(ecs, cluster: str, marker: str) -> list[str]:
    """Every task of ``cluster`` started with ``marker``, running or stopped."""
    arns: list[str] = []
    for status in ("RUNNING", "STOPPED"):
        for page in ecs.get_paginator("list_tasks").paginate(
            cluster=cluster, startedBy=marker, desiredStatus=status
        ):
            arns.extend(page["taskArns"])
    return sorted(arns)


@tags(
    "axis:happy-path", "cap:c3", "concern:data-plane", "dp:api",
    "plane:control", "plane:data",
)
def run(ctx) -> None:
    """A revision requiring only FARGATE but valid for EC2 lists EC2 in its compatibilities, so
    StartTask places it on a registered EC2 container instance as an EC2 task that runs to exit
    code 0: StartTask checks the computed compatibilities, not requiresCompatibilities.
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    ec2_tags = [{"Key": "sim2real", "Value": CHECK}]

    subnet = _public_subnet(ctx, ec2, ec2_tags)
    profile = _agent_profile(ctx, iam)

    cluster = ctx.unique_name("sim2real-st-fg-")
    cluster_arn = ecs.create_cluster(
        clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(
        lambda c=cluster: _retry_delete(
            lambda: ecs.delete_cluster(cluster=c),
            "ClusterContainsContainerInstancesException",
            "ClusterNotFoundException",
        )
    )
    assert re.fullmatch(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(cluster)}",
        cluster_arn,
    ), f"unexpected cluster ARN: {cluster_arn!r}"

    family = ctx.unique_name("sim2real-st-fgonly-")
    fargate_only = _register(ecs, family, ["FARGATE"])
    ctx.on_cleanup(lambda a=fargate_only: _drop_task_definition(ecs, a))
    _shaped(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:task-definition/"
        rf"{re.escape(family)}:[1-9][0-9]*",
        fargate_only,
        "task definition ARN",
    )

    ami = _shaped(
        r"ami-[0-9a-f]{8,17}",
        ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"],
        "ECS-optimized AMI id",
    )
    instance_id = None
    for attempt in range(10):
        try:
            instance_id = ec2.run_instances(
                ImageId=ami,
                InstanceType=_INSTANCE_TYPE,
                MinCount=1,
                MaxCount=1,
                IamInstanceProfile={"Name": profile},
                UserData=f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n",
                NetworkInterfaces=[
                    {"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": True}
                ],
                MetadataOptions={"HttpTokens": "required"},
                InstanceInitiatedShutdownBehavior="terminate",
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": ec2_tags},
                    {"ResourceType": "volume", "Tags": ec2_tags},
                ],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # EC2 refuses a new instance profile until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    ctx.on_cleanup(
        _teardown(lambda i=instance_id: _terminate(ctx, ec2, i), "InvalidInstanceID.NotFound")
    )
    _shaped(r"i-[0-9a-f]{8,17}", instance_id, "instance id")

    def joined():
        arns = [
            a
            for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster)
            for a in page["containerInstanceArns"]
        ]
        if not arns:
            return None
        found = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)
        return next(
            (c for c in found["containerInstances"] if c["ec2InstanceId"] == instance_id), None
        )

    instance = _wait_for(
        ctx,
        joined,
        lambda c: c is not None and c["status"] == "ACTIVE" and c["agentConnected"],
        cap_s=600,
        what="the container instance registered and connected",
    )
    instance_arn = instance["containerInstanceArn"]
    ctx.on_cleanup(
        _teardown(
            lambda a=instance_arn: ecs.deregister_container_instance(
                cluster=cluster, containerInstance=a, force=True
            ),
            "ClusterNotFoundException",
        )
    )
    _shaped(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:container-instance/"
        rf"{re.escape(cluster)}/[0-9a-f]{{32}}",
        instance_arn,
        "container instance ARN",
    )

    network = {"awsvpcConfiguration": {"subnets": [subnet], "assignPublicIp": "DISABLED"}}

    revision = ecs.describe_task_definition(taskDefinition=fargate_only)["taskDefinition"]
    required = revision.get("requiresCompatibilities")
    computed = revision.get("compatibilities") or []
    assert required == ["FARGATE"] and "EC2" in computed, (
        f"the revision reads requiresCompatibilities {required!r}, compatibilities {computed!r}"
    )

    started = ecs.start_task(
        cluster=cluster,
        taskDefinition=fargate_only,
        containerInstances=[instance_arn],
        networkConfiguration=network,
        startedBy="start-task",
    )
    for task in started.get("tasks", []):
        ctx.on_cleanup(lambda t=task["taskArn"]: _stop_and_wait(ctx, ecs, cluster, t))
    placed = [(t.get("launchType"), t.get("containerInstanceArn")) for t in started.get("tasks", [])]
    assert started.get("failures") == [] and placed == [("EC2", instance_arn)], (
        f"StartTask of the FARGATE-only revision placed {placed!r}, "
        f"failures {started.get('failures')!r}"
    )
    task_arn = _shaped(
        rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:task/"
        rf"{re.escape(cluster)}/[0-9a-f]{{32}}",
        started["tasks"][0]["taskArn"],
        "task ARN",
    )

    done = _wait_for(
        ctx,
        lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0],
        lambda t: t["lastStatus"] == "STOPPED",
        cap_s=300,
        what="the started task stopped",
    )
    exits = [(c["name"], c.get("exitCode")) for c in done["containers"]]
    assert exits == [("worker", 0)], (
        f"the task's container exits were {exits!r}, stop reason {done.get('stoppedReason')!r}"
    )
    assert (done["launchType"], done["taskDefinitionArn"]) == ("EC2", fargate_only), (
        f"the stopped task reads launchType {done['launchType']!r} "
        f"from {done['taskDefinitionArn']!r}"
    )
    listed = _tasks_started_by(ecs, cluster, "start-task")
    assert listed == [task_arn], f"tasks listed for the StartTask call: {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
