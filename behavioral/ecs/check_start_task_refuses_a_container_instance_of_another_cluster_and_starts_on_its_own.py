"""start-task-refuses-a-container-instance-of-another-cluster-and-starts-on-its-own."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-task-refuses-a-container-instance-of-another-cluster-and-starts-on-its-own"
GROUP = "partial-batch"
SERVICES = ["ecs"]

_RUN_BUDGET_S = 1200
_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
          "2a72550bb0fa21f562db34ad3ed2813f388a20a82cb38fafa9f040078f1cda76")
_AGENT_ACTIONS = [
    "ecs:DeregisterContainerInstance", "ecs:DiscoverPollEndpoint", "ecs:Poll",
    "ecs:RegisterContainerInstance", "ecs:StartTelemetrySession", "ecs:SubmitAttachmentStateChanges",
    "ecs:SubmitContainerStateChange", "ecs:SubmitTaskStateChange", "ecs:UpdateContainerInstancesState",
    "ecs:TagResource",
]
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _undo(fn, *gone: str):
    """A cleanup calling ``fn`` that returns only on the resource's own ``gone`` codes."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_it


def _within(ctx, ceiling: float) -> float:
    """``ceiling`` seconds, trimmed to what is left of the check's own time."""
    ceiling = min(ceiling, _RUN_BUDGET_S)
    left = ctx.time_left()
    return ceiling if left is None else max(1.0, min(ceiling, left - 90))


def _poll(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; the pause grows from 2 s so a ready target answers at once."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _network(ctx, ec2) -> str:
    """A public subnet in a VPC of the check's own, in a zone that offers t3.micro; its id."""
    spec = [{"ResourceType": "vpc", "Tags": _TAG}]
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=[{"ResourceType": "internet-gateway", "Tags": _TAG}])["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                         "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_undo(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                         "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers t3.micro; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=[{"ResourceType": "route-table", "Tags": _TAG}])["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_route_table(RouteTableId=table), "InvalidRouteTableID.NotFound"))
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
    ctx.on_cleanup(_undo(lambda: ec2.disassociate_route_table(AssociationId=assoc), "InvalidAssociationID.NotFound"))
    return subnet


def _instance_profile(ctx, iam) -> str:
    """An instance profile whose role carries only what the container agent calls; its name."""
    name = ctx.unique_name("sim2real-ecsagent-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    agent = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": _AGENT_ACTIONS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="agent", PolicyDocument=json.dumps(agent))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="agent"), "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_undo(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
                         "NoSuchEntity"))
    return name


def _cluster(ctx, ecs, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_undo(lambda: _drop_cluster(ecs, name), "ClusterNotFoundException"))
    return name


def _drop_cluster(ecs, name: str) -> None:
    """Delete the cluster once its deregistered instances and stopped tasks have let go of it."""
    pause = 2.0
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=name)
            return
        except ClientError as exc:
            busy = exc.response["Error"]["Code"] in (
                "ClusterContainsContainerInstancesException", "ClusterContainsTasksException")
            if not busy or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _family(ctx, ecs, memory: int) -> str:
    """A one-container task definition that sleeps with ``memory`` MiB reserved; its ARN."""
    family = ctx.unique_name("sim2real-sleeper-")
    arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[{"name": "sleeper", "image": _IMAGE, "essential": True,
                               "memory": memory, "cpu": 64, "command": ["sleep", "900"]}],
        tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_undo(lambda: _drop_family(ecs, arn)))
    return arn


def _drop_family(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _launch(ctx, ec2, ssm, subnet: str, profile: str, cluster: str) -> str:
    """One tagged t3.micro that joins ``cluster`` through its agent; its instance id."""
    ami = ssm.get_parameter(
        Name="/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id")["Parameter"]["Value"]
    user_data = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    pause = 2.0
    for attempt in range(10):
        try:
            iid = ec2.run_instances(
                ImageId=ami, InstanceType="t3.micro", MinCount=1, MaxCount=1,
                IamInstanceProfile={"Name": profile}, UserData=user_data,
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "AssociatePublicIpAddress": True}],
                MetadataOptions={"HttpTokens": "required"},
                InstanceInitiatedShutdownBehavior="terminate",
                TagSpecifications=[{"ResourceType": "instance", "Tags": _TAG},
                                   {"ResourceType": "volume", "Tags": _TAG}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile is not usable by EC2 until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(_undo(lambda: _terminate(ec2, iid), "InvalidInstanceID.NotFound"))
    return iid


def _terminate(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    _poll(lambda: ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]["Name"],
          lambda state: state == "terminated", budget_s=400, what=f"instance {iid} terminating")


def _joined(ctx, ecs, cluster: str, iid: str) -> dict:
    """The ACTIVE, connected container instance that ``iid`` registered in ``cluster``."""

    def read():
        arns = [a for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster)
                for a in page["containerInstanceArns"]]
        if not arns:
            return None
        found = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"]
        return next((c for c in found if c["ec2InstanceId"] == iid), None)

    ci = _poll(read, lambda c: c is not None and c["status"] == "ACTIVE" and c["agentConnected"],
               budget_s=_within(ctx, 480), what=f"the instance joining cluster {cluster}")
    arn = ci["containerInstanceArn"]
    ctx.on_cleanup(_undo(lambda: ecs.deregister_container_instance(cluster=cluster, containerInstance=arn,
                                                                    force=True), "ClusterNotFoundException"))
    return ci


def _stop_all(ecs, cluster: str, arns: list) -> None:
    """Stop ``arns`` and wait until each is STOPPED."""
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn)
    if arns:
        _poll(lambda: [t["lastStatus"] for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]],
              lambda states: states == ["STOPPED"] * len(arns), budget_s=300, what="the tasks stopping")


def _bare_arn(ci_arn: str) -> str:
    """The container instance ARN with its cluster segment dropped."""
    prefix, _, rest = ci_arn.partition(":container-instance/")
    return f"{prefix}:container-instance/{rest.rsplit('/', 1)[-1]}"


def _tasks_on(ecs, cluster: str, started_by: str) -> list:
    return sorted(a for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, startedBy=started_by)
                  for a in page["taskArns"])


def _refusal(fn) -> tuple:
    """The error code and message ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTask scopes container instances to its cluster: an ARN of another cluster's instance
    refuses the request, its bare id is MISSING in failures[] beside a task started on the own one."""
    ec2, ecs = ctx.client("ec2"), ctx.client("ecs")
    subnet = _network(ctx, ec2)
    profile = _instance_profile(ctx, ctx.client("iam"))
    home = _cluster(ctx, ecs, "sim2real-home-")
    other = _cluster(ctx, ecs, "sim2real-other-")
    family = _family(ctx, ecs, memory=128)
    ssm = ctx.client("ssm")
    home_iid = _launch(ctx, ec2, ssm, subnet, profile, home)
    other_iid = _launch(ctx, ec2, ssm, subnet, profile, other)
    home_ci = _joined(ctx, ecs, home, home_iid)["containerInstanceArn"]
    other_ci = _joined(ctx, ecs, other, other_iid)["containerInstanceArn"]

    whole = ctx.unique_name("sim2real-whole-")
    # A target that wrongly accepts the request below leaves tasks only this marker finds.
    ctx.on_cleanup(lambda: _stop_all(ecs, home, _tasks_on(ecs, home, whole)))
    code, message = _refusal(lambda: ecs.start_task(
        cluster=home, taskDefinition=family, containerInstances=[home_ci, other_ci], startedBy=whole))
    assert (code, message) == ("InvalidParameterException", "Invalid identifier: cluster identifiers mismatch"), (
        f"an ARN naming another cluster should refuse the whole request, got {code!r}: {message!r}")
    assert _tasks_on(ecs, home, whole) == [], (
        f"the refused request started tasks: {_tasks_on(ecs, home, whole)!r}")

    marker = ctx.unique_name("sim2real-mixed-")
    other_id = other_ci.rsplit("/", 1)[-1]
    mixed = ecs.start_task(cluster=home, taskDefinition=family, containerInstances=[home_ci, other_id],
                           startedBy=marker)
    started = [t["taskArn"] for t in mixed["tasks"]]
    ctx.on_cleanup(lambda a=list(started): _stop_all(ecs, home, a))
    assert [t["containerInstanceArn"] for t in mixed["tasks"]] == [home_ci], (
        f"expected one task on the instance of the named cluster, got {mixed['tasks']!r}")
    assert mixed["failures"] == [{"arn": _bare_arn(other_ci), "reason": "MISSING"}], (
        f"expected the other cluster's instance refused as MISSING, got {mixed['failures']!r}")
    listed = _poll(lambda: _tasks_on(ecs, home, marker), lambda v: v == started,
                   budget_s=_within(ctx, 60), what="ListTasks on the named cluster showing the started task")
    assert listed == started, f"ListTasks on the named cluster holds {listed!r}, expected {started!r}"
    assert _tasks_on(ecs, other, marker) == [], (
        f"the refused entry left a task in the other cluster: {_tasks_on(ecs, other, marker)!r}")
    seen = ecs.describe_container_instances(cluster=other, containerInstances=[other_ci])["containerInstances"][0]
    held = (seen["runningTasksCount"], seen["pendingTasksCount"])
    assert held == (0, 0), f"the refused instance holds running and pending tasks {held!r}, expected none"

    control_marker = ctx.unique_name("sim2real-own-")
    control = ecs.start_task(cluster=other, taskDefinition=family, containerInstances=[other_ci],
                             startedBy=control_marker)
    placed = [t["taskArn"] for t in control["tasks"]]
    ctx.on_cleanup(lambda a=list(placed): _stop_all(ecs, other, a))
    assert control["failures"] == [], f"the instance refused a task in its own cluster: {control['failures']!r}"
    assert [t["containerInstanceArn"] for t in control["tasks"]] == [other_ci], (
        f"expected the task on the instance of its own cluster, got {control['tasks']!r}")
    own = _poll(lambda: _tasks_on(ecs, other, control_marker), lambda v: v == placed,
                budget_s=_within(ctx, 60), what="ListTasks on the other cluster showing the control task")
    assert own == placed, f"ListTasks on the other cluster holds {own!r}, expected {placed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
