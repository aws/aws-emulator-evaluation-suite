"""run-task-awsvpc-copies-stop-at-the-m5ad-2xlarge-interface-limit."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-task-awsvpc-copies-stop-at-the-m5ad-2xlarge-interface-limit"
GROUP = "placement"
SERVICES = ["ecs"]

INSTANCE_TYPE = "m5ad.2xlarge"
IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "8fc67cade8ce6958c944f6e6883efc4122a95ee0094c30ff925ac9621c0fcabb"
)
AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"

# Registration of a fresh container instance and the release of task interfaces take minutes.
_CHECK_DEADLINE_S = 1500.0
_STEP_S = 600.0


def _left(ctx, ceiling: float) -> float:
    """The smaller of ``ceiling`` and what the run still has, keeping a margin for teardown."""
    ceiling = min(ceiling, _CHECK_DEADLINE_S)
    remaining = ctx.time_left()
    return ceiling if remaining is None else max(1.0, min(ceiling, remaining - 120))


def _poll(read, ok, *, budget_s: float, what: str):
    """Read until ``ok`` accepts the answer, backing off from 2 s to 20 s between reads."""
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        answer = read()
        if ok(answer):
            return answer
        if time.monotonic() >= stop:
            raise AssertionError(f"gave up waiting for {what} after {budget_s:.0f}s; last read {answer!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _teardown(undo, *gone: str):
    """Run ``undo``; only the named not-found codes count as already deleted, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _tag_spec(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _network(ctx, ec2, name: str) -> tuple[str, str]:
    """An own VPC with one public subnet in a zone that offers the instance type; (subnet, group)."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])[
            "AvailabilityZones"
        ]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone in {ctx.region} offers {INSTANCE_TYPE}; offerings {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"], lambda st: st == "available",
          budget_s=120, what=f"vpc {vpc} to become available")
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    gateway = ec2.create_internet_gateway(TagSpecifications=_tag_spec("internet-gateway", name))[
        "InternetGateway"
    ]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=gateway),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(_teardown(lambda: ec2.detach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc),
                             "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.71.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet))
    ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})

    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=_tag_spec("route-table", name))[
        "RouteTable"
    ]["RouteTableId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    link = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ec2.disassociate_route_table(AssociationId=link),
                             "InvalidAssociationID.NotFound"))

    group = ec2.create_security_group(
        GroupName=name, Description="sim2real task and instance group, no ingress", VpcId=vpc,
        TagSpecifications=_tag_spec("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ec2, subnet, group))
    return subnet, group


def _interfaces_gone(ec2, subnet: str) -> None:
    """Wait until every interface ECS or EC2 placed in the subnet has been released."""
    _poll(
        lambda: ec2.describe_network_interfaces(Filters=[{"Name": "subnet-id", "Values": [subnet]}])[
            "NetworkInterfaces"
        ],
        lambda found: not found,
        budget_s=600, what=f"the interfaces in subnet {subnet} to be released",
    )


def _delete_group(ec2, subnet: str, group: str) -> None:
    _interfaces_gone(ec2, subnet)
    _teardown(lambda: ec2.delete_security_group(GroupId=group), "InvalidGroup.NotFound")()


def _delete_subnet(ec2, subnet: str) -> None:
    _interfaces_gone(ec2, subnet)
    _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")()


def _instance_policy() -> str:
    """What the ECS agent needs to register, poll and report, with nothing else."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance",
                "ecs:DiscoverPollEndpoint", "ecs:Poll", "ecs:StartTelemetrySession",
                "ecs:Submit*", "ecs:UpdateContainerInstancesState", "ec2:DescribeTags",
            ],
            "Resource": "*",
        }],
    })


def _instance_profile(ctx, iam, name: str) -> tuple[str, str]:
    """An instance profile for the container agent; (profile ARN, role ARN)."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=_instance_policy())
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"),
                             "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
                             "NoSuchEntity"))
    return arn, role


def _launch(ctx, ec2, *, name: str, cluster: str, profile: str, subnet: str, group: str) -> str:
    """One container instance joining ``cluster``; retries only while the new profile propagates."""
    image = ctx.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    boot = base64.b64encode(f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n".encode()).decode()
    for attempt in range(10):
        try:
            made = ec2.run_instances(
                ImageId=image, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Arn": profile}, SubnetId=subnet, SecurityGroupIds=[group],
                UserData=boot, MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=_tag_spec("instance", name) + _tag_spec("volume", name),
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValue" or "iamInstanceProfile" not in err["Message"] or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    instance = made["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance), "InvalidInstanceID.NotFound"))
    return instance


def _terminate(ec2, instance: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance])
    _poll(lambda: ec2.describe_instances(InstanceIds=[instance])["Reservations"][0]["Instances"][0]["State"]["Name"],
          lambda st: st == "terminated", budget_s=400, what=f"instance {instance} to terminate")


def _stop_all(ecs, cluster: str, arns: list) -> None:
    """Stop every task this check started and wait until each is STOPPED."""
    if not arns:
        return
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
    _poll(lambda: _last_status(ecs, cluster, arns), lambda st: set(st) == {"STOPPED"},
          budget_s=300, what="every started task to reach STOPPED")


def _last_status(ecs, cluster: str, arns: list) -> list:
    return [t["lastStatus"] for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]]


def _id_only(instance_arn: str) -> str:
    """``failures[].arn`` names a container instance as account-level ARN plus its id, no cluster."""
    prefix, _, path = instance_arn.partition(":container-instance/")
    return prefix + ":container-instance/" + path.split("/")[-1]


def _tasks_on(ecs, cluster: str, instance_arn: str, status: str) -> list:
    found = []
    for page in ecs.get_paginator("list_tasks").paginate(
        cluster=cluster, containerInstance=instance_arn, desiredStatus=status
    ):
        found += page["taskArns"]
    return sorted(found)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On one m5ad.2xlarge whose instance role reads awsvpcTrunking disabled,
    RunTask places one awsvpc copy per interface beyond the primary (three),
    reports the fourth as RESOURCE:ENI against that instance, and places one again once a copy has stopped.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    """
    ec2, ecs, iam = ctx.client("ec2"), ctx.client("ecs"), ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-eni-")

    subnet, group = _network(ctx, ec2, name)
    profile, role = _instance_profile(ctx, iam, name)

    # The container agent registers as the instance role, so that role's effective setting decides trunking.
    effective = ecs.list_account_settings(name="awsvpcTrunking", principalArn=role, effectiveSettings=True)
    values = [s["value"] for s in effective["settings"] if s["name"] == "awsvpcTrunking"]
    assert values == ["disabled"], (
        f"the instance role's effective awsvpcTrunking setting must read disabled for the untrunked "
        f"interface limit to apply; ListAccountSettings returned {values!r}")

    # Each awsvpc task takes one attachable interface; the instance's primary interface takes one more.
    info = ec2.describe_instance_types(InstanceTypes=[INSTANCE_TYPE])["InstanceTypes"][0]["NetworkInfo"]
    task_limit = info["MaximumNetworkInterfaces"] - 1
    assert task_limit >= 1, f"{INSTANCE_TYPE} reports {info['MaximumNetworkInterfaces']} network interfaces"

    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))

    family = ecs.register_task_definition(
        family=name, networkMode="awsvpc", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "idle", "image": IMAGE, "essential": True,
                               "cpu": 128, "memory": 128, "command": ["sleep", "900"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: (ecs.deregister_task_definition(taskDefinition=family),
                            ecs.delete_task_definitions(taskDefinitions=[family])))

    instance = _launch(ctx, ec2, name=name, cluster=name, profile=profile, subnet=subnet, group=group)

    def joined():
        arns = ecs.list_container_instances(cluster=name)["containerInstanceArns"]
        if not arns:
            return []
        return ecs.describe_container_instances(cluster=name, containerInstances=arns)["containerInstances"]

    hosts = _poll(
        joined,
        lambda found: any(c["ec2InstanceId"] == instance and c["status"] == "ACTIVE" and c["agentConnected"]
                          for c in found),
        budget_s=_left(ctx, _STEP_S), what=f"instance {instance} to join the cluster ACTIVE",
    )
    host = next(c["containerInstanceArn"] for c in hosts if c["ec2InstanceId"] == instance)
    ctx.on_cleanup(_teardown(
        lambda: ecs.deregister_container_instance(cluster=name, containerInstance=host, force=True),
        "ClusterNotFoundException"))

    started: list = []
    ctx.on_cleanup(lambda: _stop_all(ecs, name, started))
    network = {"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [group]}}

    first = ecs.run_task(cluster=name, taskDefinition=family, count=task_limit + 1, launchType="EC2",
                         networkConfiguration=network)
    placed = sorted(t["taskArn"] for t in first["tasks"])
    started += placed
    assert len(placed) == task_limit, (
        f"RunTask for {task_limit + 1} awsvpc copies on one {INSTANCE_TYPE} must place exactly "
        f"{task_limit}; it placed {len(placed)} and reported {first['failures']!r}")
    reasons = [(f.get("arn"), f.get("reason")) for f in first["failures"]]
    assert reasons == [(_id_only(host), "RESOURCE:ENI")], (
        f"the copy past the interface limit must be one RESOURCE:ENI failure naming the instance; "
        f"got {first['failures']!r}")

    on_host = _poll(lambda: _tasks_on(ecs, name, host, "RUNNING"), lambda arns: arns == placed,
                    budget_s=_left(ctx, 120), what="ListTasks on the instance to name the placed copies")
    assert on_host == placed, f"ListTasks names {on_host!r} on the instance, RunTask placed {placed!r}"
    described = ecs.describe_tasks(cluster=name, tasks=placed)["tasks"]
    kinds = sorted(a["type"] for t in described for a in t.get("attachments", []))
    assert kinds == ["ElasticNetworkInterface"] * task_limit, (
        f"each placed awsvpc copy must carry one ElasticNetworkInterface attachment; got {kinds!r}")

    # Freeing one interface: the stopped copy's slot is placeable again.
    ecs.stop_task(cluster=name, task=placed[0], reason="sim2real release one slot")
    _poll(lambda: _last_status(ecs, name, [placed[0]]), lambda st: st == ["STOPPED"],
          budget_s=_left(ctx, 300), what=f"task {placed[0]} to reach STOPPED")
    again = ecs.run_task(cluster=name, taskDefinition=family, count=1, launchType="EC2",
                         networkConfiguration=network)
    started += [t["taskArn"] for t in again["tasks"]]
    assert len(again["tasks"]) == 1 and again["failures"] == [], (
        f"with one copy stopped, a single awsvpc copy must be placed on the instance; "
        f"placed {len(again['tasks'])}, failures {again['failures']!r}")
    assert again["tasks"][0]["containerInstanceArn"] == host, (
        "the replacement copy must land on the only container instance in the cluster")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
