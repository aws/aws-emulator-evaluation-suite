"""start-timeout-expiry-keeps-the-dependent-container-from-starting."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-timeout-expiry-keeps-the-dependent-container-from-starting"
GROUP = "container-dependencies"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
# How long the dependency may take to reach COMPLETE before its dependent gives up.
_START_TIMEOUT_S = 30
# The slow run's dependency outlives the timeout by a wide margin.
_SLOW_SLEEP_S = 600
_MAIN_EXIT = 7
# A shell that ignores SIGTERM is killed (128 + SIGKILL) when its task stops.
_KILLED_EXIT = 137


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float, interval_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)


def _network(ctx, ec2, label: str):
    """A tagged VPC with one public subnet and a security group with no ingress."""

    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label},
                                                {"Key": "Name", "Value": label}]}]

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    igw = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda g=igw: ec2.delete_internet_gateway(InternetGatewayId=g),
                             "InvalidInternetGatewayID.NotFound"))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_teardown(
        lambda g=igw, v=vpc: ec2.detach_internet_gateway(InternetGatewayId=g, VpcId=v),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "association.main", "Values": ["true"]}]
    )["RouteTables"]
    assert len(tables) == 1, f"expected the new VPC's one main route table, got {len(tables)}"
    ec2.create_route(RouteTableId=tables[0]["RouteTableId"], DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw)
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region reports no available availability zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet: _delete_subnet(ec2, s))
    group = ec2.create_security_group(GroupName=label, Description="sim2real task egress only",
                                      VpcId=vpc, TagSpecifications=spec("security-group"))["GroupId"]
    ctx.on_cleanup(lambda g=group, v=vpc: _delete_group(ec2, g, v))
    return subnet, group


def _interfaces_released(ec2, vpc: str) -> None:
    """Wait until the task interfaces placed in the VPC are released."""
    _poll(lambda: ec2.describe_network_interfaces(
              Filters=[{"Name": "vpc-id", "Values": [vpc]}])["NetworkInterfaces"],
          lambda enis: not enis, "release of the task interfaces in the VPC", 240.0)


def _delete_group(ec2, group: str, vpc: str) -> None:
    _interfaces_released(ec2, vpc)
    try:
        ec2.delete_security_group(GroupId=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _delete_subnet(ec2, subnet: str) -> None:
    try:
        ec2.delete_subnet(SubnetId=subnet)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
            raise


def _stop_and_wait(ecs, cluster: str, task: str) -> None:
    ecs.stop_task(cluster=cluster, task=task, reason="sim2real cleanup")
    _poll(lambda: ecs.describe_tasks(cluster=cluster, tasks=[task])["tasks"],
          lambda ts: not ts or ts[0]["lastStatus"] == "STOPPED", "task STOPPED", 300.0)


def _container(task: dict, name: str) -> dict:
    found = [c for c in task["containers"] if c["name"] == name]
    assert len(found) == 1, f"expected one container named {name!r}, got {task['containers']!r}"
    return found[0]


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A dependency that misses its startTimeout keeps the dependent container from ever starting
    and stops the task, while the same task whose dependency completes in time runs the dependent.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerDefinition.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-ecs-stto-")
    tag = [{"key": "sim2real", "value": label}]

    subnet, group = _network(ctx, ec2, label)

    cluster = ecs.create_cluster(clusterName=label, tags=tag)["cluster"]["clusterArn"]
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c),
                             "ClusterNotFoundException"))

    td = ecs.register_task_definition(
        family=label,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        tags=tag,
        containerDefinitions=[
            {
                "name": "gate",
                "image": _IMAGE,
                "essential": False,
                "startTimeout": _START_TIMEOUT_S,
                "command": ["sh", "-c", 'sleep "$GATE_SLEEP"'],
                "environment": [{"name": "GATE_SLEEP", "value": "0"}],
            },
            {
                "name": "main",
                "image": _IMAGE,
                "essential": True,
                "command": ["sh", "-c", f"exit {_MAIN_EXIT}"],
                "dependsOn": [{"containerName": "gate", "condition": "COMPLETE"}],
            },
        ],
    )["taskDefinition"]
    td_arn = td["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda a=td_arn: ecs.delete_task_definitions(taskDefinitions=[a]),
                             "ClientException"))
    ctx.on_cleanup(_teardown(lambda a=td_arn: ecs.deregister_task_definition(taskDefinition=a),
                             "ClientException"))
    gate_def = [c for c in td["containerDefinitions"] if c["name"] == "gate"][0]
    assert gate_def.get("startTimeout") == _START_TIMEOUT_S, (
        f"startTimeout read back as {gate_def.get('startTimeout')!r}, set {_START_TIMEOUT_S}"
    )

    network = {"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [group],
                                       "assignPublicIp": "ENABLED"}}
    tasks = {}
    for run_name, sleep_s in (("fast", 0), ("slow", _SLOW_SLEEP_S)):
        resp = ecs.run_task(
            cluster=cluster, taskDefinition=td_arn, launchType="FARGATE", count=1,
            networkConfiguration=network, startedBy=label[:36],
            overrides={"containerOverrides": [
                {"name": "gate", "environment": [{"name": "GATE_SLEEP", "value": str(sleep_s)}]}
            ]},
        )
        for placed in resp["tasks"]:
            ctx.on_cleanup(lambda t=placed["taskArn"]: _stop_and_wait(ecs, cluster, t))
        assert len(resp["tasks"]) == 1 and not resp["failures"], (
            f"RunTask for the {run_name} run placed {len(resp['tasks'])} task(s), "
            f"failures {resp['failures']!r}"
        )
        tasks[run_name] = resp["tasks"][0]["taskArn"]

    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 15.0))
    final = _poll(
        lambda: ecs.describe_tasks(cluster=cluster, tasks=list(tasks.values()))["tasks"],
        lambda ts: len(ts) == 2 and all(t["lastStatus"] == "STOPPED" for t in ts),
        "both tasks STOPPED", budget, 2.0,
    )
    by_arn = {t["taskArn"]: t for t in final}
    fast, slow = by_arn[tasks["fast"]], by_arn[tasks["slow"]]

    assert _container(fast, "gate").get("exitCode") == 0, _container(fast, "gate")
    assert _container(fast, "main").get("exitCode") == _MAIN_EXIT, (
        f"the dependent of a dependency that completed in time should run and exit {_MAIN_EXIT}, "
        f"got {_container(fast, 'main')!r}"
    )
    assert fast.get("stopCode") == "EssentialContainerExited", (
        f"the fast run should stop when its essential container exits, got {fast.get('stopCode')!r}"
    )

    slow_gate = _container(slow, "gate")
    assert slow_gate.get("lastStatus") == "STOPPED" and slow_gate.get("exitCode") == _KILLED_EXIT, (
        f"the slow run's dependency should have started and still be sleeping when the task "
        f"stopped, so it is killed (exit {_KILLED_EXIT}); got {slow_gate!r}"
    )
    slow_main = _container(slow, "main")
    assert slow_main.get("exitCode") is None, (
        f"the dependent must never run once its dependency missed startTimeout, got {slow_main!r}"
    )
    assert slow_main.get("lastStatus") == "STOPPED", (
        f"the dependent should end STOPPED, got {slow_main.get('lastStatus')!r}"
    )
    assert slow.get("stopCode") == "TaskFailedToStart", (
        f"a task whose dependent gave up should stop as TaskFailedToStart, got "
        f"{slow.get('stopCode')!r} ({slow.get('stoppedReason')!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
