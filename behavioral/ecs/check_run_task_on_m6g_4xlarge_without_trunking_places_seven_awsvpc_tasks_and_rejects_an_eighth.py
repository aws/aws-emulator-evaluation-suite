"""run-task-on-m6g-4xlarge-without-trunking-places-seven-awsvpc-tasks-and-rejects-an-eighth."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-on-m6g-4xlarge-without-trunking-places-seven-awsvpc-tasks-and-rejects-an-eighth"
GROUP = "task-placement"
SERVICES = ["ecs"]

_INSTANCE_TYPE = "m6g.4xlarge"
# Awsvpc tasks the instance hosts without trunking: its interface limit less the primary one.
_LIMIT = 7
_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/arm64/recommended/image_id"
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
# What the container agent calls to register, poll and report task state.
_AGENT_ACTIONS = [
    "ec2:DescribeTags",
    "ecs:DeregisterContainerInstance",
    "ecs:DiscoverPollEndpoint",
    "ecs:Poll",
    "ecs:RegisterContainerInstance",
    "ecs:StartTelemetrySession",
    "ecs:SubmitAttachmentStateChanges",
    "ecs:SubmitContainerStateChange",
    "ecs:SubmitTaskStateChange",
    "ecs:TagResource",
    "ecs:UpdateContainerInstancesState",
]
_ENI_DETAIL = "Instance network interface limit exceeded."
# Launch, boot and agent registration of one container instance.
_REGISTER_TIMEOUT_S = 480
# An awsvpc task stops only once its ENI has been detached and deleted.
_STOP_TIMEOUT_S = 240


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


def _bounded(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 30.0))


def _poll(what: str, read, budget_s: float):
    """``read()`` until it returns something truthy; raises naming ``what`` at the deadline."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(2)


def _delete_when_released(delete, budget_s: float = 300.0) -> None:
    """Retry a network delete while an ENI still holds it, backing off, at most 10 attempts."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound"):
                return
            if code != "DependencyViolation" or attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 40.0)


def _network(ctx, ec2) -> tuple[str, str]:
    """An own VPC with one public subnet in a zone offering the instance type; (subnet, group)."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    name = ctx.unique_name("sim2real-ecseni-")

    def spec(kind: str) -> list:
        return [{"ResourceType": kind, "Tags": tag + [{"Key": "Name", "Value": name}]}]

    vpc = ec2.create_vpc(CidrBlock="10.44.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    igw = ec2.create_internet_gateway(TagSpecifications=spec("internet-gateway"))
    igw_id = igw["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
            "InvalidInternetGatewayID.NotFound",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc)
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc),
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
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.44.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_when_released(lambda: ec2.delete_subnet(SubnetId=subnet)))

    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=spec("route-table"))
    rt_id = rt["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_route_table(RouteTableId=rt_id), "InvalidRouteTableID.NotFound")
    )
    ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    assoc = ec2.associate_route_table(RouteTableId=rt_id, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.disassociate_route_table(AssociationId=assoc),
            "InvalidAssociationID.NotFound",
        )
    )

    # No ingress rule: the instance and its tasks only reach out, to ECS and the image registry.
    sg = ec2.create_security_group(
        GroupName=name, Description="sim2real ecs eni placement", VpcId=vpc,
        TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_when_released(lambda: ec2.delete_security_group(GroupId=sg)))
    return subnet, sg


def _instance_profile(ctx, iam) -> str:
    """An instance profile whose role lets the container agent join a cluster; returns its name."""
    name = ctx.unique_name("sim2real-ecseni-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
             "Action": "sts:AssumeRole"}
        ],
    }
    iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    agent = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps(agent))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"), "NoSuchEntity"
        )
    )
    iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity")
    )
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(
            lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
            "NoSuchEntity",
        )
    )
    return name


def _launch(ctx, ec2, ami: str, subnet: str, sg: str, profile: str, cluster: str) -> str:
    """One tagged container instance joining ``cluster``; retries only while the profile propagates."""
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    pause = 2.0
    for attempt in range(10):
        try:
            resp = ec2.run_instances(
                ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Name": profile}, UserData=user_data,
                NetworkInterfaces=[
                    {"DeviceIndex": 0, "SubnetId": subnet, "Groups": [sg],
                     "AssociatePublicIpAddress": True}
                ],
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[
                    {"ResourceType": rt, "Tags": [{"Key": "sim2real", "Value": CHECK}]}
                    for rt in ("instance", "volume", "network-interface")
                ],
            )
            return resp["Instances"][0]["InstanceId"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            propagating = (
                exc.response["Error"]["Code"] == "InvalidParameterValue"
                and "instance profile" in message.lower()
            )
            if not propagating or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("run_instances never returned an instance")


def _terminate(ctx, ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])

    def gone():
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        return res[0]["Instances"][0]["State"]["Name"] == "terminated"

    _poll(f"instance {instance_id} terminating", gone, _bounded(ctx, 300))


def _wait_stopped(ctx, ecs, cluster: str, arns: list[str]) -> None:
    def stopped():
        tasks = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
        return len(tasks) == len(arns) and all(t["lastStatus"] == "STOPPED" for t in tasks)

    _poll(f"{len(arns)} task(s) stopping", stopped, _bounded(ctx, _STOP_TIMEOUT_S))


def _stop_tasks(ctx, ecs, cluster: str, arns: list[str]) -> None:
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
    _wait_stopped(ctx, ecs, cluster, arns)


def _failures(resp: dict) -> list[tuple[str, str, str]]:
    """Each placement failure as (container instance id, reason, detail)."""
    return [
        (f["arn"].rsplit("/", 1)[-1], f.get("reason"), f.get("detail")) for f in resp["failures"]
    ]


def _run(ecs, cluster: str, family: str, subnet: str, sg: str, count: int) -> dict:
    return ecs.run_task(
        cluster=cluster, taskDefinition=family, launchType="EC2", count=count,
        networkConfiguration={
            "awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [sg]}
        },
        tags=[{"key": "sim2real", "value": CHECK}],
    )


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Without ENI trunking an m6g.4xlarge container instance hosts seven awsvpc tasks; an eighth is
    refused RESOURCE:ENI and placed once one of the seven has stopped and released its interface.
    Only this without-trunking limit is graded, never the limit with awsvpcTrunking on.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/api_failures_messages.html
    """
    ec2 = ctx.client("ec2")
    ecs = ctx.client("ecs")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    subnet, sg = _network(ctx, ec2)
    profile = _instance_profile(ctx, iam)
    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]

    cluster = ctx.unique_name("sim2real-ecseni-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(
        _teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException")
    )

    family = ctx.unique_name("sim2real-ecseni-")
    td_arn = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["EC2"],
        containerDefinitions=[
            {"name": "idle", "image": _IMAGE, "essential": True, "memory": 64,
             "command": ["sleep", "900"]}
        ],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_task_definition() -> None:
        ecs.deregister_task_definition(taskDefinition=td_arn)
        ecs.delete_task_definitions(taskDefinitions=[td_arn])

    ctx.on_cleanup(_drop_task_definition)

    instance_id = _launch(ctx, ec2, ami, subnet, sg, profile, cluster)
    ctx.on_cleanup(lambda: _terminate(ctx, ec2, instance_id))

    def registered():
        arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
        if not arns:
            return None
        cis = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)
        return [c for c in cis["containerInstances"]
                if c["ec2InstanceId"] == instance_id and c["status"] == "ACTIVE"
                and c["agentConnected"]]

    ci = _poll(
        f"{_INSTANCE_TYPE} registering with the cluster", registered,
        _bounded(ctx, _REGISTER_TIMEOUT_S),
    )[0]
    ci_arn = ci["containerInstanceArn"]
    ci_id = ci_arn.rsplit("/", 1)[-1]
    ctx.on_cleanup(
        _teardown(
            lambda: ecs.deregister_container_instance(
                cluster=cluster, containerInstance=ci_arn, force=True
            ),
            "ClusterNotFoundException",
        )
    )

    at_limit = _run(ecs, cluster, family, subnet, sg, _LIMIT)
    placed = [t["taskArn"] for t in at_limit["tasks"]]
    if placed:
        ctx.on_cleanup(lambda arns=list(placed): _stop_tasks(ctx, ecs, cluster, arns))
    assert at_limit["failures"] == [] and len(placed) == _LIMIT, (
        f"{_LIMIT} awsvpc tasks on an {_INSTANCE_TYPE} without trunking: placed {len(placed)}, "
        f"failures {at_limit['failures']!r}"
    )
    assert {t["containerInstanceArn"] for t in at_limit["tasks"]} == {ci_arn}, (
        f"the {_LIMIT} tasks were not placed on the cluster's only container instance"
    )

    over = _run(ecs, cluster, family, subnet, sg, 1)
    extra = [t["taskArn"] for t in over["tasks"]]
    if extra:
        ctx.on_cleanup(lambda arns=list(extra): _stop_tasks(ctx, ecs, cluster, arns))
    assert extra == [], f"an awsvpc task past {_LIMIT} was placed on a full instance: {len(extra)} task(s)"
    assert _failures(over) == [(ci_id, "RESOURCE:ENI", _ENI_DETAIL)], (
        f"the task past the limit got failures {[f[1:] for f in _failures(over)]!r} on "
        f"{sum(f[0] == ci_id for f in _failures(over))} matching instance(s), expected one "
        f"RESOURCE:ENI {_ENI_DETAIL!r} naming the container instance"
    )

    listed = set(ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"])
    assert listed == set(placed), (
        f"the cluster lists {len(listed)} running task(s), expected exactly the {_LIMIT} placed "
        f"(extra: {len(listed - set(placed))}, missing: {len(set(placed) - listed)})"
    )

    ecs.stop_task(cluster=cluster, task=placed[0], reason="free one interface")
    _wait_stopped(ctx, ecs, cluster, [placed[0]])

    def placed_again():
        resp = _run(ecs, cluster, family, subnet, sg, 1)
        if resp["tasks"]:
            return resp
        assert _failures(resp) == [(ci_id, "RESOURCE:ENI", _ENI_DETAIL)], (
            f"after a stop the retry failed with {[f[1:] for f in _failures(resp)]!r}"
        )
        return None

    pause = 2.0
    retry = None
    for _ in range(10):
        retry = placed_again()
        if retry:
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert retry, "a released interface never let the task past the limit be placed"
    third = [t["taskArn"] for t in retry["tasks"]]
    ctx.on_cleanup(lambda arns=list(third): _stop_tasks(ctx, ecs, cluster, arns))
    assert retry["failures"] == [] and len(third) == 1, (
        f"after one stop, placing one task gave {len(third)} task(s) and {retry['failures']!r}"
    )

    running = set(ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"])
    assert running == set(placed[1:]) | {third[0]}, (
        f"after the swap the cluster lists {len(running)} running task(s), expected the "
        "surviving tasks and the newly placed one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
