"""awsvpc-run-task-on-m6id-4xlarge-places-seven-and-refuses-the-eighth-for-eni."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "awsvpc-run-task-on-m6id-4xlarge-places-seven-and-refuses-the-eighth-for-eni"
GROUP = "placement-limits"
SERVICES = ["ecs"]

_INSTANCE_TYPE = "m6id.4xlarge"
# Without a trunk interface an m6id.4xlarge hosts at most 7 awsvpc tasks: 8 interfaces, one primary.
_TASK_LIMIT = 7
_REGISTER_DEADLINE_S = 420.0
_RUNNING_DEADLINE_S = 300.0
_STOPPED_DEADLINE_S = 240.0
_REOPEN_DEADLINE_S = 180.0
_TERMINATED_DEADLINE_S = 420.0
_ENI_DETAIL = "Instance network interface limit exceeded."
_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_AGENT_ACTIONS = [
    "ecs:DiscoverPollEndpoint",
    "ecs:Poll",
    "ecs:RegisterContainerInstance",
    "ecs:DeregisterContainerInstance",
    "ecs:StartTelemetrySession",
    "ecs:SubmitAttachmentStateChanges",
    "ecs:SubmitContainerStateChange",
    "ecs:SubmitTaskStateChange",
    "ecs:UpdateContainerInstancesState",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, timeout_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s; raise naming the last value on timeout."""
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {timeout_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _retry_dependency(fn, *, attempts: int = 10) -> None:
    """Run a network delete, backing off while a just-released interface still holds it."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))


def _ec2_tags(name: str, kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx, ec2, name: str) -> tuple[list[str], str]:
    """An own VPC with a public subnet in each of up to 3 zones that offer the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16",
                         TagSpecifications=_ec2_tags(name, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)),
                             "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    igw = ec2.create_internet_gateway(
        TagSpecifications=_ec2_tags(name, "internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda: _retry_dependency(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_ec2_tags(name, "route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)

    subnets = []
    for index, zone in enumerate(zones[:3]):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.71.{index + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=_ec2_tags(name, "subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(
            lambda sid=subnet: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=sid)),
            "InvalidSubnetID.NotFound"))
        assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(_teardown(lambda aid=assoc: ec2.disassociate_route_table(AssociationId=aid),
                                 "InvalidAssociationID.NotFound"))
        subnets.append(subnet)

    group = ec2.create_security_group(
        GroupName=name, Description="sim2real awsvpc task interfaces, no ingress", VpcId=vpc,
        TagSpecifications=_ec2_tags(name, "security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(
        lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=group)),
        "InvalidGroup.NotFound"))
    return subnets, group


def _instance_role(ctx, iam, name: str) -> None:
    """A container instance role whose inline policy holds only what the agent calls."""
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))


def _launch(ec2, ami: str, subnets: list[str], group: str, profile: str, cluster: str,
            name: str) -> tuple[str, str]:
    """Launch the container instance in the first zone with capacity; ``(instance, subnet)``."""
    refusals = []
    for subnet in subnets:
        try:
            return _launch_in(ec2, ami, subnet, group, profile, cluster, name), subnet
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            refusals.append(subnet)
    raise AssertionError(f"no zone had {_INSTANCE_TYPE} capacity across {len(refusals)} subnets")


def _launch_in(ec2, ami: str, subnet: str, group: str, profile: str, cluster: str, name: str) -> str:
    """Launch in one subnet, retrying while a new instance profile propagates."""
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    for attempt in range(10):
        try:
            return ec2.run_instances(
                ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Name": profile}, UserData=user_data,
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "Groups": [group],
                                    "AssociatePublicIpAddress": True}],
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=_ec2_tags(name, "instance") + _ec2_tags(name, "volume"),
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    raise AssertionError("unreachable")


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])

    def _state() -> str:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        return found[0]["Instances"][0]["State"]["Name"]

    _wait_for(_state, lambda s: s == "terminated", timeout_s=_TERMINATED_DEADLINE_S,
              what=f"instance {_INSTANCE_TYPE} terminated")


def _stop_tasks(ecs, cluster: str, arns: list[str]) -> None:
    """Stop the tasks and wait until each is STOPPED, so its interface is released."""
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
    _wait_for(lambda: _task_states(ecs, cluster, arns),
              lambda s: set(s.values()) == {"STOPPED"},
              timeout_s=_STOPPED_DEADLINE_S, what="every task STOPPED")


def _failures(response: dict) -> list[tuple]:
    """Each failure as (container instance id, reason, detail); the ARN form may omit the cluster."""
    return [(f.get("arn", "").rsplit("/", 1)[-1], f.get("reason"), f.get("detail"))
            for f in response["failures"]]


def _task_states(ecs, cluster: str, arns: list[str]) -> dict[str, str]:
    tasks = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
    return {t["taskArn"]: t["lastStatus"] for t in tasks}


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An m6id.4xlarge registered without a trunk interface places 7 awsvpc tasks of a RunTask
    for 8 and reports the eighth as a RESOURCE:ENI failure; a stopped task's slot then reopens.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-eni-limit-")

    _instance_role(ctx, iam, name)

    subnets, group = _network(ctx, ec2, name)

    cluster = ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    cluster_arn = cluster["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_arn), "ClusterNotFoundException"))

    family = ecs.register_task_definition(
        family=name, networkMode="awsvpc", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "sleeper", "image": _IMAGE, "essential": True,
                               "cpu": 128, "memory": 128, "command": ["sleep", "3600"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_task_definition() -> None:
        ecs.deregister_task_definition(taskDefinition=family)
        ecs.delete_task_definitions(taskDefinitions=[family])

    ctx.on_cleanup(_drop_task_definition)

    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    # A capacity refusal moves to the next zone at once rather than through SDK retries.
    launcher = ctx.client("ec2", config=Config(retries={"mode": "standard", "max_attempts": 2}))
    instance_id, subnet = _launch(launcher, ami, subnets, group, name, cluster_arn, name)
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    def _active_instances() -> list[str]:
        return ecs.list_container_instances(cluster=cluster_arn, status="ACTIVE")["containerInstanceArns"]

    ci_arn = _wait_for(_active_instances, lambda arns: len(arns) == 1,
                       timeout_s=_REGISTER_DEADLINE_S, what="one ACTIVE container instance")[0]
    ctx.on_cleanup(_teardown(
        lambda: ecs.deregister_container_instance(cluster=cluster_arn, containerInstance=ci_arn,
                                                  force=True),
        "ClusterNotFoundException"))
    described = ecs.describe_container_instances(cluster=cluster_arn, containerInstances=[ci_arn])
    assert described["containerInstances"][0]["ec2InstanceId"] == instance_id, (
        f"the registered container instance is {described['containerInstances'][0]['ec2InstanceId']!r}, "
        "not the instance launched for the cluster"
    )
    # A trunk-enabled instance holds its trunk interface by the time it is ACTIVE.
    assert described["containerInstances"][0].get("attachments", []) == [], (
        "the container instance registered with attachments "
        f"{[a.get('type') for a in described['containerInstances'][0]['attachments']]!r}, "
        "so it carries a trunk interface and the per-instance task limit is not the untrunked one"
    )

    def _attached() -> int:
        found = ec2.describe_network_interfaces(
            Filters=[{"Name": "attachment.instance-id", "Values": [instance_id]}])["NetworkInterfaces"]
        return len(found)

    before = _attached()
    assert before == 1, f"{before} interfaces attached before any task ran, expected the primary only"

    ci_id = ci_arn.rsplit("/", 1)[1]
    network = {"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [group]}}

    def _run(count: int) -> dict:
        return ecs.run_task(cluster=cluster_arn, taskDefinition=family, launchType="EC2",
                            count=count, networkConfiguration=network)

    burst = _run(_TASK_LIMIT + 1)
    placed = [t["taskArn"] for t in burst["tasks"]]
    if placed:
        ctx.on_cleanup(lambda arns=list(placed): _stop_tasks(ecs, cluster_arn, arns))
    assert len(placed) == _TASK_LIMIT, (
        f"RunTask for {_TASK_LIMIT + 1} placed {len(placed)} tasks, expected {_TASK_LIMIT}; "
        f"failures {burst['failures']!r}"
    )
    assert _failures(burst) == [(ci_id, "RESOURCE:ENI", _ENI_DETAIL)], (
        f"the task over the limit was reported as {burst['failures']!r}, expected one RESOURCE:ENI "
        "failure naming the container instance"
    )
    assert {t["containerInstanceArn"] for t in burst["tasks"]} == {ci_arn}, (
        f"tasks were placed on {sorted({t['containerInstanceArn'] for t in burst['tasks']})!r}"
    )

    states = _wait_for(lambda: _task_states(ecs, cluster_arn, placed),
                       lambda s: len(s) == _TASK_LIMIT and set(s.values()) == {"RUNNING"},
                       timeout_s=_RUNNING_DEADLINE_S, what=f"{_TASK_LIMIT} RUNNING tasks")
    assert set(states) == set(placed), f"DescribeTasks returned {len(states)} of the placed tasks"

    attached = _wait_for(_attached, lambda n: n == _TASK_LIMIT + 1, timeout_s=120.0,
                         what="the primary plus one interface per task attached")
    assert attached == _TASK_LIMIT + 1, f"{attached} interfaces attached to the instance"

    full = _run(1)
    if full["tasks"]:
        ctx.on_cleanup(lambda arns=[t["taskArn"] for t in full["tasks"]]: _stop_tasks(ecs, cluster_arn, arns))
    assert full["tasks"] == [], f"a full instance accepted {len(full['tasks'])} more task(s)"
    assert _failures(full) == [(ci_id, "RESOURCE:ENI", _ENI_DETAIL)], (
        f"one task on the full instance was reported as {full['failures']!r}"
    )

    ecs.stop_task(cluster=cluster_arn, task=placed[0], reason="sim2real frees one interface")
    _wait_for(lambda: _task_states(ecs, cluster_arn, [placed[0]]),
              lambda s: s.get(placed[0]) == "STOPPED",
              timeout_s=_STOPPED_DEADLINE_S, what="the stopped task to reach STOPPED")

    def _retry() -> dict:
        response = _run(1)
        if response["tasks"]:
            ctx.on_cleanup(
                lambda arns=[t["taskArn"] for t in response["tasks"]]: _stop_tasks(ecs, cluster_arn, arns))
        return response

    # The released interface may free the slot some time after STOPPED; only ENI refusals wait.
    retry = _wait_for(_retry,
                      lambda r: r["tasks"] or _failures(r) != [(ci_id, "RESOURCE:ENI", _ENI_DETAIL)],
                      timeout_s=_REOPEN_DEADLINE_S, what="the freed slot to accept one task")
    assert retry["failures"] == [], f"the freed slot refused the task: {retry['failures']!r}"
    assert [t["containerInstanceArn"] for t in retry["tasks"]] == [ci_arn], (
        f"the freed slot placed {len(retry['tasks'])} task(s), expected one on the instance"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
