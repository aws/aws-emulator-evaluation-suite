"""m6gd-4xlarge-instance-places-seven-awsvpc-tasks-and-rejects-the-eighth."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6gd-4xlarge-instance-places-seven-awsvpc-tasks-and-rejects-the-eighth"
GROUP = "placement"
SERVICES = ["ecs"]

_INSTANCE_TYPE = "m6gd.4xlarge"  # large-instance: the documented interface limit is stated for this exact type
_TASK_LIMIT = 7
_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/arm64/recommended/image_id"
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
_ENI_DETAIL = "Instance network interface limit exceeded."
_REGISTER_BUDGET_S = 480
_STOP_BUDGET_S = 300
_TERMINATE_BUDGET_S = 420
_FREED_BUDGET_S = 90

_AGENT_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "ecs:RegisterContainerInstance",
            "ecs:DeregisterContainerInstance",
            "ecs:DiscoverPollEndpoint",
            "ecs:Poll",
            "ecs:StartTelemetrySession",
            "ecs:SubmitAttachmentStateChanges",
            "ecs:SubmitContainerStateChange",
            "ecs:SubmitTaskStateChange",
            "ecs:UpdateContainerInstancesState",
        ],
        "Resource": "*",
    }],
}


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


def _wait_for(read, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until it returns something truthy; raise naming ``what`` when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s")
        time.sleep(pause_s)


def _usable_zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"
    return zones[0]


def _ec2_tags(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx, ec2, name: str) -> tuple[str, str, str]:
    """An own VPC with one public subnet, so the agent reaches ECS and the task's image registry."""
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=_ec2_tags("vpc", name))
    vpc_id = vpc["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=_ec2_tags("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=_ec2_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    rtb_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=_ec2_tags("route-table", name))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=rtb_id),
                             "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=rtb_id, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw_id)
    assoc_id = ec2.associate_route_table(RouteTableId=rtb_id, SubnetId=subnet_id)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=assoc_id),
                             "InvalidAssociationID.NotFound"))

    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real task network, no ingress", VpcId=vpc_id,
        TagSpecifications=_ec2_tags("security-group", name))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _delete_group_when_free(ec2, sg_id), "InvalidGroup.NotFound"))
    return vpc_id, subnet_id, sg_id


def _delete_group_when_free(ec2, sg_id: str) -> None:
    """Delete the group once no network interface uses it; task interfaces leave after the task."""
    _wait_for(lambda: not ec2.describe_network_interfaces(
        Filters=[{"Name": "group-id", "Values": [sg_id]}])["NetworkInterfaces"],
        "release of the task network interfaces", _TERMINATE_BUDGET_S)
    ec2.delete_security_group(GroupId=sg_id)


def _instance_profile(ctx, iam, name: str) -> str:
    """A container-instance role with an inline agent policy, wrapped in an instance profile."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps(_AGENT_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"),
                             "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return name, role_arn


def _trunking_values(ecs, role_arn: str) -> list:
    """The awsvpcTrunking values in effect for the container instance's own role."""
    settings = ecs.list_account_settings(
        name="awsvpcTrunking", principalArn=role_arn, effectiveSettings=True)["settings"]
    return [s["value"] for s in settings if s["name"] == "awsvpcTrunking"]


def _launch(ec2, ami: str, subnet_id: str, sg_id: str, profile: str, cluster: str, name: str) -> str:
    """Launch one container instance; the new instance profile can take a few seconds to be usable."""
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    for attempt in range(10):
        try:
            return ec2.run_instances(
                ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Name": profile}, UserData=user_data,
                MetadataOptions={"HttpTokens": "required"},
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [sg_id],
                                    "AssociatePublicIpAddress": True}],
                TagSpecifications=_ec2_tags("instance", name) + _ec2_tags("volume", name),
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "").lower()
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or "instance profile" not in msg:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the new instance profile never became usable for RunInstances")


def _terminate(ec2, ecs, cluster: str, instance_id: str) -> None:
    ci = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
    for arn in ci:
        ecs.deregister_container_instance(cluster=cluster, containerInstance=arn, force=True)
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": _TERMINATE_BUDGET_S // 2})


def _stop_and_wait(ecs, cluster: str, task_arn: str) -> None:
    ecs.stop_task(cluster=cluster, task=task_arn, reason="sim2real cleanup")
    _wait_for(lambda: ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]["lastStatus"]
              == "STOPPED", f"task {task_arn.rsplit('/', 1)[-1]} reaching STOPPED", _STOP_BUDGET_S)


def _ci_id(arn: str) -> str:
    """The container instance id, the last ARN segment in both the short and the long ARN form."""
    return arn.rsplit("/", 1)[-1]


def _failure(f: dict) -> tuple:
    return (_ci_id(f.get("arn", "")), f.get("reason"), f.get("detail"))


def _run(ecs, cluster: str, taskdef: str, count: int, subnet_id: str, sg_id: str) -> dict:
    return ecs.run_task(
        cluster=cluster, taskDefinition=taskdef, count=count, launchType="EC2",
        networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet_id], "securityGroups": [sg_id]}},
        tags=[{"key": "sim2real", "value": CHECK}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """An m6gd.4xlarge container instance without ENI trunking holds seven awsvpc tasks: RunTask for
    8 places 7 and refuses the eighth for want of an interface; a freed interface takes one.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    """
    ec2, ecs, iam, ssm = ctx.client("ec2"), ctx.client("ecs"), ctx.client("iam"), ctx.client("ssm")
    name = ctx.unique_name("sim2real-eni-")

    profile, role_arn = _instance_profile(ctx, iam, name)
    trunking = _trunking_values(ecs, role_arn)
    assert trunking == ["disabled"], (
        f"awsvpcTrunking in effect for the instance role reads {trunking!r}, expected ['disabled']; "
        "the interface limit asserted here is the one without trunking")
    _vpc_id, subnet_id, sg_id = _network(ctx, ec2, name)

    cluster = ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    cluster_arn = cluster["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=cluster_arn), "ClusterNotFoundException"))

    family = name
    td = ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "idle", "image": _IMAGE, "essential": True,
                               "cpu": 64, "memory": 64, "command": ["sleep", "1500"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_taskdef(arn=td):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_teardown(_drop_taskdef, "ClientException"))

    ami = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    instance_id = _launch(ec2, ami, subnet_id, sg_id, profile, cluster_arn, name)
    ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, ecs, cluster_arn, iid))

    ci_arn = _wait_for(lambda: ecs.list_container_instances(
        cluster=cluster_arn, status="ACTIVE")["containerInstanceArns"],
        "container instance registration", _REGISTER_BUDGET_S)[0]
    ci = ecs.describe_container_instances(cluster=cluster_arn, containerInstances=[ci_arn])
    assert ci["containerInstances"][0]["ec2InstanceId"] == instance_id, (
        f"the registered container instance is not the launched one: {ci['containerInstances']!r}")

    over = _run(ecs, cluster_arn, td, _TASK_LIMIT + 1, subnet_id, sg_id)
    placed = [t["taskArn"] for t in over["tasks"]]
    for arn in placed:
        ctx.on_cleanup(lambda a=arn: _stop_and_wait(ecs, cluster_arn, a))
    assert len(placed) == _TASK_LIMIT, (
        f"RunTask count={_TASK_LIMIT + 1} placed {len(placed)} task(s), expected {_TASK_LIMIT}; "
        f"failures were {over['failures']!r}")
    got = [_failure(f) for f in over["failures"]]
    assert got == [(_ci_id(ci_arn), "RESOURCE:ENI", _ENI_DETAIL)], (
        f"the unplaced task's failure was {got!r}, expected one RESOURCE:ENI failure "
        "naming the container instance")
    hosts = {t["containerInstanceArn"] for t in over["tasks"]}
    assert hosts == {ci_arn}, f"placed tasks landed on {hosts!r}, expected the one container instance"

    def _listed() -> list:
        return ecs.list_tasks(cluster=cluster_arn, desiredStatus="RUNNING")["taskArns"]

    _wait_for(lambda: sorted(_listed()) == sorted(placed), "the cluster listing the placed tasks", 60)
    listed = _listed()
    assert sorted(listed) == sorted(placed), (
        f"the cluster lists {len(listed)} running task(s), expected only the {len(placed)} placed")

    again = _run(ecs, cluster_arn, td, 1, subnet_id, sg_id)
    for t in again["tasks"]:
        ctx.on_cleanup(lambda a=t["taskArn"]: _stop_and_wait(ecs, cluster_arn, a))
    got = [_failure(f) for f in again["failures"]]
    assert again["tasks"] == [] and got == [(_ci_id(ci_arn), "RESOURCE:ENI", _ENI_DETAIL)], (
        f"a further task on the full instance gave tasks={len(again['tasks'])} "
        f"failures={got!r}, expected one RESOURCE:ENI refusal")

    _stop_and_wait(ecs, cluster_arn, placed[0])
    # The stopped task's interface may detach a little after STOPPED: retry only that refusal.
    deadline, pause = time.monotonic() + _FREED_BUDGET_S, 2.0
    while True:
        freed = _run(ecs, cluster_arn, td, 1, subnet_id, sg_id)
        for t in freed["tasks"]:
            ctx.on_cleanup(lambda a=t["taskArn"]: _stop_and_wait(ecs, cluster_arn, a))
        eni_only = all(f.get("reason") == "RESOURCE:ENI" for f in freed["failures"])
        if freed["tasks"] or not eni_only or time.monotonic() > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    assert len(freed["tasks"]) == 1 and freed["failures"] == [], (
        f"after one task stopped, RunTask gave tasks={len(freed['tasks'])} "
        f"failures={[_failure(f) for f in freed['failures']]!r}, expected the freed interface "
        "to take one task")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
