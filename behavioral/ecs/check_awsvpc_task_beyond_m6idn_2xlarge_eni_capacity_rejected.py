"""awsvpc-task-beyond-m6idn-2xlarge-eni-capacity-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "awsvpc-task-beyond-m6idn-2xlarge-eni-capacity-rejected"
GROUP = "placement"
SERVICES = ["ecs"]

_INSTANCE_TYPE = "m6idn.2xlarge"
_TASK_LIMIT = 3
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux"
    "@sha256:3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_AMI_PARAM = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_BUDGET_S = 1500
_AGENT_ACTIONS = [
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
    "ec2:DescribeTags",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, what: str, budget_s: float):
    """Poll ``read()`` until it returns something truthy; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 120.0))


def _sim_tags(name: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]


def _network(ctx, ec2, name: str) -> dict:
    """A VPC with one internet-routed subnet in a zone that offers the instance type."""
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
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offered in {sorted(offered)!r}"
    net: dict = {}

    def _drop_network() -> None:
        if net.get("subnet"):
            _wait_for(
                lambda: not ec2.describe_network_interfaces(
                    Filters=[{"Name": "subnet-id", "Values": [net["subnet"]]}]
                )["NetworkInterfaces"],
                "the subnet's network interfaces being released",
                300,
            )
        steps = []
        if net.get("sg"):
            steps.append(lambda: ec2.delete_security_group(GroupId=net["sg"]))
        if net.get("subnet"):
            steps.append(lambda: ec2.delete_subnet(SubnetId=net["subnet"]))
        if net.get("igw"):
            steps.append(
                lambda: ec2.detach_internet_gateway(InternetGatewayId=net["igw"], VpcId=net["vpc"])
            )
            steps.append(lambda: ec2.delete_internet_gateway(InternetGatewayId=net["igw"]))
        steps.append(lambda: ec2.delete_vpc(VpcId=net["vpc"]))
        for step in steps:
            _teardown(
                step,
                "InvalidGroup.NotFound",
                "InvalidSubnetID.NotFound",
                "InvalidInternetGatewayID.NotFound",
                "InvalidVpcID.NotFound",
            )()

    net["vpc"] = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _sim_tags(name)}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_drop_network)
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[net["vpc"]], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    net["igw"] = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _sim_tags(name)}]
    )["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=net["igw"], VpcId=net["vpc"])
    main_rt = ec2.describe_route_tables(
        Filters=[
            {"Name": "vpc-id", "Values": [net["vpc"]]},
            {"Name": "association.main", "Values": ["true"]},
        ]
    )["RouteTables"][0]["RouteTableId"]
    ec2.create_route(
        RouteTableId=main_rt, DestinationCidrBlock="0.0.0.0/0", GatewayId=net["igw"]
    )
    net["subnet"] = ec2.create_subnet(
        VpcId=net["vpc"],
        CidrBlock="10.71.1.0/24",
        AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _sim_tags(name)}],
    )["Subnet"]["SubnetId"]
    ec2.modify_subnet_attribute(SubnetId=net["subnet"], MapPublicIpOnLaunch={"Value": True})
    # No ingress rule: the agent and the tasks only dial out.
    net["sg"] = ec2.create_security_group(
        GroupName=name,
        Description="sim2real ecs eni capacity",
        VpcId=net["vpc"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _sim_tags(name)}],
    )["GroupId"]
    return net


def _instance_role(ctx, iam, name: str) -> str:
    """An instance profile whose role may run the container agent."""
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
        Tags=[{"Key": "sim2real", "Value": name}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="container-agent",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}],
            }
        ),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"),
            "NoSuchEntity",
        )
    )
    iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": name}]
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


def _launch(ctx, ec2, ssm, net: dict, profile: str, cluster: str, name: str) -> str:
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    delay = 2.0
    for attempt in range(10):
        try:
            instance_id = ec2.run_instances(
                ImageId=ami,
                InstanceType=_INSTANCE_TYPE,
                MinCount=1,
                MaxCount=1,
                SubnetId=net["subnet"],
                SecurityGroupIds=[net["sg"]],
                IamInstanceProfile={"Name": profile},
                UserData=user_data,
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[
                    {"ResourceType": "instance", "Tags": _sim_tags(name)},
                    {"ResourceType": "volume", "Tags": _sim_tags(name)},
                ],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile is not usable by EC2 until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)

    def _terminate() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200}
        )

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))
    return instance_id


def _container_instance(ctx, ecs, cluster: str, instance_id: str) -> dict:
    def _active():
        arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
        if not arns:
            return None
        for ci in ecs.describe_container_instances(cluster=cluster, containerInstances=arns)[
            "containerInstances"
        ]:
            if (
                ci["ec2InstanceId"] == instance_id
                and ci["status"] == "ACTIVE"
                and ci["agentConnected"]
            ):
                return ci
        return None

    ci = _wait_for(_active, f"{_INSTANCE_TYPE} registering as an ACTIVE container instance",
                   _left(ctx, 600))
    arn = ci["containerInstanceArn"]
    ctx.on_cleanup(
        _teardown(
            lambda: ecs.deregister_container_instance(
                cluster=cluster, containerInstance=arn, force=True
            )
        )
    )
    return ci


def _running(ctx, ecs, cluster: str, arns: list[str]) -> list[dict]:
    def _all_running():
        got = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
        stopped = [t for t in got if t["lastStatus"] == "STOPPED"]
        assert not stopped, (
            f"a task stopped before running: "
            f"{[(t.get('stopCode'), t.get('stoppedReason')) for t in stopped]!r}"
        )
        return got if len(got) == len(arns) and all(
            t["lastStatus"] == "RUNNING" for t in got
        ) else None

    return _wait_for(_all_running, f"{len(arns)} task(s) reaching RUNNING", _left(ctx, 420))


def _stop_all(ecs, cluster: str, arns: list[str]) -> None:
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="sim2real teardown")
    _wait_for(
        lambda: all(
            t["lastStatus"] == "STOPPED"
            for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
        ),
        "the check's tasks stopping",
        300,
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx):
    """Without ENI trunking an m6idn.2xlarge container instance hosts at most 3 awsvpc tasks.

    RunTask places tasks up to that limit and refuses the next with RESOURCE:ENI until one stops.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-instance-eni.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/api_failures_messages.html
    """
    ecs, ec2, iam, ssm = ctx.client("ecs"), ctx.client("ec2"), ctx.client("iam"), ctx.client("ssm")
    name = ctx.unique_name("sim2real-ecs-eni-")

    net = _network(ctx, ec2, name)
    profile = _instance_role(ctx, iam, name)

    cluster = ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": name}])[
        "cluster"
    ]["clusterArn"]
    ctx.on_cleanup(
        _teardown(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException")
    )

    instance_id = _launch(ctx, ec2, ssm, net, profile, name, name)
    ci = _container_instance(ctx, ecs, cluster, instance_id)
    ci_arn = ci["containerInstanceArn"]
    trunk = [a for a in ci.get("attributes", []) if a["name"] == "ecs.awsvpc-trunk-id"]
    assert trunk == [], f"the container instance registered with a trunk interface: {trunk!r}"

    td = ecs.register_task_definition(
        family=name,
        networkMode="awsvpc",
        requiresCompatibilities=["EC2"],
        containerDefinitions=[
            {
                "name": "idle",
                "image": _IMAGE,
                "essential": True,
                "cpu": 64,
                "memory": 64,
                "command": ["sleep", "1200"],
            }
        ],
        tags=[{"key": "sim2real", "value": name}],
    )["taskDefinition"]["taskDefinitionArn"]

    def _drop_td() -> None:
        ecs.deregister_task_definition(taskDefinition=td)
        ecs.delete_task_definitions(taskDefinitions=[td])

    ctx.on_cleanup(_teardown(_drop_td))

    placed: list[str] = []
    ctx.on_cleanup(lambda: _stop_all(ecs, cluster, placed) if placed else None)
    network = {
        "awsvpcConfiguration": {
            "subnets": [net["subnet"]],
            "securityGroups": [net["sg"]],
            "assignPublicIp": "DISABLED",
        }
    }

    def _run(count: int) -> dict:
        resp = ecs.run_task(
            cluster=cluster,
            taskDefinition=td,
            launchType="EC2",
            count=count,
            networkConfiguration=network,
        )
        placed.extend(t["taskArn"] for t in resp["tasks"])
        return resp

    # At the limit: both tasks are placed and each gets its own interface.
    at_limit = _run(_TASK_LIMIT)
    assert at_limit["failures"] == [], (
        f"RunTask at the limit refused: {[f.get('reason') for f in at_limit['failures']]!r}"
    )
    assert len(at_limit["tasks"]) == _TASK_LIMIT, (
        f"RunTask count={_TASK_LIMIT} placed {len(at_limit['tasks'])} task(s)"
    )
    first = [t["taskArn"] for t in at_limit["tasks"]]
    running = _running(ctx, ecs, cluster, first)
    enis = {
        d["value"]
        for t in running
        for a in t["attachments"]
        if a["type"] == "ElasticNetworkInterface"
        for d in a["details"]
        if d["name"] == "networkInterfaceId"
    }
    assert len(enis) == _TASK_LIMIT, f"expected {_TASK_LIMIT} distinct task ENIs, got {len(enis)}"
    assert {t["containerInstanceArn"] for t in running} == {ci_arn}, (
        "the tasks were not placed on the check's only container instance"
    )

    # One over: the request is answered with a placement failure and no task.
    over = _run(1)
    assert over["tasks"] == [], f"a task beyond the ENI limit was placed: {len(over['tasks'])}"
    # The failure names the container instance by its id, in the ARN form without the cluster.
    ci_id = ci_arn.rsplit("/", 1)[1]
    got = [
        (f.get("arn", "").rsplit("/", 1)[-1] == ci_id, f.get("reason"), f.get("detail"))
        for f in over["failures"]
    ]
    assert got == [(True, "RESOURCE:ENI", "Instance network interface limit exceeded.")], (
        f"expected one RESOURCE:ENI failure naming the container instance, got "
        f"(names it, reason, detail) {got!r}"
    )
    listed = set(ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"])
    assert listed == set(first), (
        f"the cluster should still run exactly the {_TASK_LIMIT} placed tasks; "
        f"listed {len(listed)}, {len(listed - set(first))} unexpected"
    )

    # Freeing one interface makes the identical request succeed.
    ecs.stop_task(cluster=cluster, task=first[0], reason="sim2real free one interface")
    _wait_for(
        lambda: ecs.describe_tasks(cluster=cluster, tasks=[first[0]])["tasks"][0]["lastStatus"]
        == "STOPPED",
        "the stopped task reaching STOPPED",
        _left(ctx, 300),
    )
    retry = None
    delay = 2.0
    for _ in range(10):
        # The interface is detached after the task stops; until then the slot is still held.
        retry = _run(1)
        if retry["tasks"] or [f.get("reason") for f in retry["failures"]] != ["RESOURCE:ENI"]:
            break
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    assert retry["failures"] == [] and len(retry["tasks"]) == 1, (
        f"RunTask after freeing an interface did not place one task: "
        f"{[(f.get('reason'), f.get('detail')) for f in retry['failures']]!r}"
    )
    _running(ctx, ecs, cluster, [retry["tasks"][0]["taskArn"]])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
