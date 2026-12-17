"""awsvpc-tasks-on-t3-micro-stop-at-its-interface-limit."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'awsvpc-tasks-on-t3-micro-stop-at-its-interface-limit'
GROUP = 'placement'
SERVICES = ['ecs']

INSTANCE_TYPE = "t3.micro"
IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
AGENT_ACTIONS = [
    "ecs:DeregisterContainerInstance",
    "ecs:DiscoverPollEndpoint",
    "ecs:Poll",
    "ecs:RegisterContainerInstance",
    "ecs:StartTelemetrySession",
    "ecs:SubmitAttachmentStateChanges",
    "ecs:SubmitContainerStateChange",
    "ecs:SubmitTaskStateChange",
    "ecs:UpdateContainerInstancesState",
]


def _undo(fn, *gone: str):
    """A teardown calling ``fn``; only the resource's own not-found codes count as deleted."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_it


def _wait_for(ctx, what: str, probe, limit_s: float = 600.0):
    """Poll ``probe`` until it returns something truthy, within ``limit_s`` and the time left."""
    left = ctx.time_left()
    budget_s = min(limit_s, left - 30) if left is not None else limit_s
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(2)


LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _instance_profile(ctx, iam) -> str:
    """The ARN of an instance profile whose role may only run the container agent."""
    name = ctx.unique_name("sim2real-eniq-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=LABEL)
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    agent = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": AGENT_ACTIONS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps(agent))
    ctx.on_cleanup(_undo(lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"),
                         "NoSuchEntity"))
    profile_arn = iam.create_instance_profile(InstanceProfileName=name,
                                              Tags=LABEL)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_undo(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))
    return profile_arn


def _delete_group(ctx, ec2, group_id: str) -> None:
    """Delete the group once no network interface still sits in it."""
    _wait_for(ctx, f"the interfaces in group {group_id} going away", lambda: not ec2.describe_network_interfaces(
        Filters=[{"Name": "group-id", "Values": [group_id]}])["NetworkInterfaces"])
    _undo(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound")()


def _retire_instance(ctx, ecs, ec2, cluster: str, instance_id: str) -> None:
    """Deregister the container instance, terminate the instance and wait until it is gone."""
    arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
    for arn in arns:
        ecs.deregister_container_instance(cluster=cluster, containerInstance=arn, force=True)
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(ctx, f"instance {instance_id} terminating", lambda: ec2.describe_instances(
        InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]["State"]["Name"] == "terminated")


def _stop_tasks(ctx, ecs, cluster: str) -> None:
    """Stop every task in the cluster and wait until each has released its interface."""
    arns = ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn)
    if arns:
        _wait_for(ctx, "the tasks stopping", lambda: all(
            t["lastStatus"] == "STOPPED" for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]))


def _run(ecs, cluster: str, family: str, subnet: str, group_id: str, count: int) -> dict:
    return ecs.run_task(
        cluster=cluster, taskDefinition=family, count=count, launchType="EC2",
        networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [group_id]}},
    )


def _running(ctx, ecs, cluster: str, arns: list[str]) -> list[dict]:
    def probe():
        got = ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]
        stopped = [t for t in got if t["lastStatus"] == "STOPPED"]
        assert not stopped, f"a placed task stopped instead of running: {stopped[0].get('stoppedReason')!r}"
        return got if all(t["lastStatus"] == "RUNNING" for t in got) else None
    return _wait_for(ctx, f"{len(arns)} task(s) running", probe)


def _refusals(answer: dict) -> list[tuple[str, str, str]]:
    """Each RunTask failure as (container instance id, reason, detail)."""
    return [(f["arn"].rsplit("/", 1)[-1], f["reason"], f.get("detail")) for f in answer["failures"]]


def _attached_interfaces(ec2, instance_id: str) -> list[dict]:
    return ec2.describe_network_interfaces(
        Filters=[{"Name": "attachment.instance-id", "Values": [instance_id]}])["NetworkInterfaces"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A t3.micro container instance runs one awsvpc task per interface beyond its primary one;
    RunTask places that many, reports the next as RESOURCE:ENI, and reuses a freed interface.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-instance-eni.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    """
    ecs, ec2, iam = ctx.client("ecs"), ctx.client("ec2"), ctx.client("iam")
    net = ctx.network()

    # t3 is outside the ENI trunking families, so each awsvpc task needs a whole interface and
    # the instance keeps its primary one.
    shape = ec2.describe_instance_types(InstanceTypes=[INSTANCE_TYPE])["InstanceTypes"][0]
    limit = shape["NetworkInfo"]["MaximumNetworkInterfaces"] - 1
    assert limit >= 1, f"{INSTANCE_TYPE} reports {limit + 1} interface(s), too few for one awsvpc task"
    profile_arn = _instance_profile(ctx, iam)

    cluster = ctx.unique_name("sim2real-eniq-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_undo(lambda: ecs.delete_cluster(cluster=cluster), "ClusterNotFoundException"))

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-eniq-"), Description="sim2real awsvpc task interfaces",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": LABEL}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ctx, ec2, group_id))

    family = ctx.unique_name("sim2real-eniq-")
    ecs.register_task_definition(
        family=family, networkMode="awsvpc", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "idle", "image": IMAGE, "memory": 128, "essential": True,
                               "command": ["sleep", "1800"]}],
        tags=[{"key": "sim2real", "value": CHECK}])
    task_def = f"{family}:1"
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[task_def]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=task_def))

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    subnet = next(net.subnets[az] for az in net.availability_zones if az in offered)
    ami = ctx.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    user_data = base64.b64encode(f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
                                 .encode()).decode()
    instance_id = None
    for attempt in range(8):
        try:
            instance_id = ec2.run_instances(
                ImageId=ami, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Arn": profile_arn}, SubnetId=subnet, SecurityGroupIds=[group_id],
                UserData=user_data, MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": LABEL},
                                   {"ResourceType": "volume", "Tags": LABEL}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            # A new instance profile takes a few seconds to become usable by EC2.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _retire_instance(ctx, ecs, ec2, cluster, instance_id))
    ctx.on_cleanup(lambda: _stop_tasks(ctx, ecs, cluster))

    def registered():
        arns = ecs.list_container_instances(cluster=cluster, status="ACTIVE")["containerInstanceArns"]
        if not arns:
            return None
        ci = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"][0]
        return ci if ci["agentConnected"] else None
    ci = _wait_for(ctx, "the instance registering as a container instance", registered)
    assert ci["ec2InstanceId"] == instance_id, (
        f"the container instance is EC2 {ci['ec2InstanceId']!r}, not the launched {instance_id!r}")
    trunk = [a for a in ci.get("attributes", []) if a["name"] == "ecs.awsvpc-trunk-id"]
    assert trunk == [], f"the container instance carries a trunk interface attribute: {trunk!r}"

    over = _run(ecs, cluster, task_def, subnet, group_id, limit + 1)
    placed = [t["taskArn"] for t in over["tasks"]]
    assert len(placed) == limit, (
        f"RunTask with count {limit + 1} placed {len(placed)} task(s), expected {limit}")
    ci_id = ci["containerInstanceArn"].rsplit("/", 1)[-1]
    eni_full = (ci_id, "RESOURCE:ENI", "Instance network interface limit exceeded.")
    assert _refusals(over) == [eni_full], (
        f"the task over the limit was reported as {over['failures']!r}, expected RESOURCE:ENI "
        "against the container instance")

    tasks = _running(ctx, ecs, cluster, placed)
    task_enis = {d["value"] for t in tasks for a in t["attachments"] if a["type"] == "ElasticNetworkInterface"
                 for d in a["details"] if d["name"] == "networkInterfaceId"}
    assert len(task_enis) == limit, f"the running tasks hold interfaces {sorted(task_enis)!r}"
    attached = {n["NetworkInterfaceId"] for n in _attached_interfaces(ec2, instance_id)}
    assert task_enis < attached and len(attached) == limit + 1, (
        f"EC2 shows {len(attached)} interface(s) on the instance; expected the primary plus the "
        f"{limit} task interfaces")

    full = _run(ecs, cluster, task_def, subnet, group_id, 1)
    assert full["tasks"] == [] and _refusals(full) == [eni_full], (
        f"one more task on the full instance gave tasks={len(full['tasks'])} failures={full['failures']!r}")

    # A bridge-mode task needs no interface of its own, so the same full instance still takes one.
    bridge_family = ctx.unique_name("sim2real-eniq-")
    ecs.register_task_definition(
        family=bridge_family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "idle", "image": IMAGE, "memory": 128, "essential": True,
                               "command": ["sleep", "1800"]}],
        tags=[{"key": "sim2real", "value": CHECK}])
    bridge_def = f"{bridge_family}:1"
    ctx.on_cleanup(lambda: ecs.delete_task_definitions(taskDefinitions=[bridge_def]))
    ctx.on_cleanup(lambda: ecs.deregister_task_definition(taskDefinition=bridge_def))
    bridged = ecs.run_task(cluster=cluster, taskDefinition=bridge_def, count=1, launchType="EC2")
    assert bridged["failures"] == [] and len(bridged["tasks"]) == 1, (
        f"a bridge-mode task on the instance whose interfaces are full gave "
        f"tasks={len(bridged['tasks'])} failures={bridged['failures']!r}")
    _running(ctx, ecs, cluster, [bridged["tasks"][0]["taskArn"]])

    ecs.stop_task(cluster=cluster, task=placed[0])
    _wait_for(ctx, "the stopped task releasing its interface", lambda: ecs.describe_tasks(
        cluster=cluster, tasks=[placed[0]])["tasks"][0]["lastStatus"] == "STOPPED")
    again = _run(ecs, cluster, task_def, subnet, group_id, 1)
    assert again["failures"] == [] and len(again["tasks"]) == 1, (
        f"after a slot was freed one task gave tasks={len(again['tasks'])} failures={again['failures']!r}")
    _running(ctx, ecs, cluster, [again["tasks"][0]["taskArn"]])


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
