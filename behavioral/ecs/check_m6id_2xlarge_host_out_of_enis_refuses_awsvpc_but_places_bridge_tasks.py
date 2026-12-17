"""m6id-2xlarge-host-out-of-enis-refuses-awsvpc-but-places-bridge-tasks."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6id-2xlarge-host-out-of-enis-refuses-awsvpc-but-places-bridge-tasks"
GROUP = "task-placement"
SERVICES = ["ecs"]

HOST_TYPE = "m6id.2xlarge"
ENI_TASK_LIMIT = 3
TAG = [{"Key": "eni-limit", "Value": "task-placement"}]
IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459"
)
AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"


def _gone_ok(fn, *codes: str):
    """Teardown running ``fn``; only the resource's own not-found ``codes`` count as done."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return undo


def _budget_s(ctx, want: float) -> float:
    """``want`` seconds, cut to what the runner still allows this check."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 60))


def _until(read, ok, *, budget_s: float, label: str):
    """Read until ``ok(answer)``; raise with the last answer when ``budget_s`` runs out."""
    stop = time.monotonic() + budget_s
    while True:
        answer = read()
        if ok(answer):
            return answer
        if time.monotonic() > stop:
            raise AssertionError(f"{label} not reached within {budget_s:.0f}s; last read {answer!r}")
        time.sleep(2)


def _host_role_policy() -> str:
    """What the ECS agent on the host needs to register, poll and report task state."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance",
                "ecs:DiscoverPollEndpoint", "ecs:Poll", "ecs:StartTelemetrySession",
                "ecs:Submit*", "ecs:UpdateContainerInstancesState", "ecs:TagResource",
                "ec2:DescribeTags",
            ],
            "Resource": "*",
        }],
    })


def _drain_tasks(ecs, cluster: str, budget_s: float) -> None:
    """Stop every task in ``cluster`` and wait until none is left running."""
    arns = ecs.list_tasks(cluster=cluster)["taskArns"]
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="check teardown")
    if arns:
        _until(lambda: ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"],
               lambda ts: all(t["lastStatus"] == "STOPPED" for t in ts),
               budget_s=budget_s, label="every task STOPPED")


def _deregister_host(ecs, cluster: str, host_arn: str) -> None:
    found = ecs.describe_container_instances(cluster=cluster, containerInstances=[host_arn])
    if any(c["status"] != "INACTIVE" for c in found["containerInstances"]):
        ecs.deregister_container_instance(cluster=cluster, containerInstance=host_arn, force=True)


def _remove_cluster(ecs, cluster: str) -> None:
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if attempt == 7 or code not in ("ClusterContainsContainerInstancesException",
                                            "ClusterContainsTasksException"):
                raise
            time.sleep(min(2 ** attempt, 20))


def _remove_group(ec2, group_id: str) -> None:
    """Delete the group once the task network interfaces that used it are released."""
    for attempt in range(9):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 30))


def _terminate_host(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id],
        WaiterConfig={"Delay": 2, "MaxAttempts": max(1, int(budget_s / 2))},
    )


def _host_profile(ctx) -> str:
    """An instance profile for the container instance, its role carrying only the agent's actions."""
    iam = ctx.client("iam")
    name = ctx.unique_name()
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=TAG)
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="ecs-agent", PolicyDocument=_host_role_policy())
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="ecs-agent"),
                            "NoSuchEntity"))
    profile_arn = iam.create_instance_profile(InstanceProfileName=name, Tags=TAG)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_gone_ok(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return profile_arn


def _family(ctx, ecs, mode: str) -> str:
    """A one-container EC2 task definition in network mode ``mode``; deleted in teardown."""
    arn = ecs.register_task_definition(
        family=ctx.unique_name(f"{mode}-"), networkMode=mode, requiresCompatibilities=["EC2"],
        containerDefinitions=[{"name": "hold", "image": IMAGE, "command": ["sleep", "600"],
                               "cpu": 64, "memory": 128, "essential": True}],
        tags=[{"key": "eni-limit", "value": "task-placement"}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_gone_ok(lambda a=arn: (ecs.deregister_task_definition(taskDefinition=a),
                                           ecs.delete_task_definitions(taskDefinitions=[a])),
                            "ClientException"))
    return arn


def _launch_host(ctx, ec2, *, cluster: str, subnets: list[str], group: str) -> tuple[str, str]:
    """One ECS-optimized host of HOST_TYPE that joins ``cluster``: its instance id and subnet.

    A zone short of HOST_TYPE capacity is passed over for the next of ``subnets``.
    """
    profile_arn = _host_profile(ctx)
    image_id = ctx.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    config = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    for i, subnet in enumerate(subnets):
        try:
            reply = _run_host(ec2, image_id=image_id, profile_arn=profile_arn, subnet=subnet,
                              group=group, cluster=cluster, user_data=config)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity" or i == len(subnets) - 1:
                raise
    instance_id = reply["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_gone_ok(lambda i=instance_id: _terminate_host(ec2, i, _budget_s(ctx, 300)),
                            "InvalidInstanceID.NotFound"), holds_earlier=True)
    return instance_id, subnet


def _run_host(ec2, *, image_id: str, profile_arn: str, subnet: str, group: str, cluster: str,
              user_data: str):
    """RunInstances for one host, waiting out IAM propagation of a fresh instance profile."""
    for attempt in range(10):
        try:
            return ec2.run_instances(
                ImageId=image_id, InstanceType=HOST_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Arn": profile_arn}, SubnetId=subnet, SecurityGroupIds=[group],
                UserData=base64.b64encode(user_data.encode()).decode(),
                TagSpecifications=[{"ResourceType": "instance", "Tags": TAG + [{"Key": "Name", "Value": cluster}]},
                                   {"ResourceType": "volume", "Tags": TAG}],
            )
        except ClientError as exc:
            # EC2 refuses a new instance profile until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An m6id.2xlarge host without ENI trunking takes three awsvpc tasks; the next is refused with
    RESOURCE:ENI while a bridge-mode task, which needs no interface, still lands on that host.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-instance-eni.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [HOST_TYPE]}])["InstanceTypeOfferings"]
    usable = [z for z in net.availability_zones if z in {o["Location"] for o in offers}]
    assert usable, f"{HOST_TYPE} is offered in none of the network's zones {net.availability_zones!r}"
    subnets = [net.subnets[z] for z in usable]

    group = ec2.create_security_group(
        GroupName=ctx.unique_name(), Description="ecs tasks, no ingress",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": TAG}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group: _remove_group(ec2, g))

    cluster = ctx.unique_name()
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "eni-limit", "value": "task-placement"}])
    ctx.on_cleanup(lambda c=cluster: _remove_cluster(ecs, c))
    awsvpc_def = _family(ctx, ecs, "awsvpc")
    bridge_def = _family(ctx, ecs, "bridge")

    instance_id, subnet = _launch_host(ctx, ec2, cluster=cluster, subnets=subnets, group=group)

    def active_host():
        arns = ecs.list_container_instances(cluster=cluster, status="ACTIVE")["containerInstanceArns"]
        found = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)[
            "containerInstances"] if arns else []
        return [c["containerInstanceArn"] for c in found
                if c["ec2InstanceId"] == instance_id and c["agentConnected"]]

    host_arn = _until(active_host, bool, budget_s=_budget_s(ctx, 480), label="host registration")[0]
    ctx.on_cleanup(lambda a=host_arn: _deregister_host(ecs, cluster, a))
    ctx.on_cleanup(lambda c=cluster: _drain_tasks(ecs, c, _budget_s(ctx, 180)))
    host_shape = rf"arn:aws:ecs:{ctx.region}:{ctx.account}:container-instance/{re.escape(cluster)}/[0-9a-f]{{32}}"
    assert re.fullmatch(host_shape, host_arn), (
        f"container instance ARN is not arn:aws:ecs:<region>:<account>:container-instance/<cluster>/<id>: {host_arn!r}")
    task_shape = rf"arn:aws:ecs:{ctx.region}:{ctx.account}:task/{re.escape(cluster)}/[0-9a-f]{{32}}"
    network = {"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [group],
                                       "assignPublicIp": "DISABLED"}}

    at_limit = ecs.run_task(cluster=cluster, taskDefinition=awsvpc_def, launchType="EC2",
                            count=ENI_TASK_LIMIT, networkConfiguration=network, startedBy="awsvpc-at-limit")
    assert at_limit["failures"] == [], f"{ENI_TASK_LIMIT} awsvpc copies were refused: {at_limit['failures']!r}"
    assert [t["containerInstanceArn"] for t in at_limit["tasks"]] == [host_arn] * ENI_TASK_LIMIT, (
        f"expected {ENI_TASK_LIMIT} copies on the host, got {[t['containerInstanceArn'] for t in at_limit['tasks']]!r}")
    assert all(re.fullmatch(task_shape, t["taskArn"]) for t in at_limit["tasks"]), (
        f"a task ARN is not arn:aws:ecs:<region>:<account>:task/<cluster>/<id>: {at_limit['tasks']!r}")

    over = ecs.run_task(cluster=cluster, taskDefinition=awsvpc_def, launchType="EC2", count=1,
                        networkConfiguration=network, startedBy="awsvpc-over")
    assert over["tasks"] == [], f"a copy past the host's interfaces was placed: {over['tasks']!r}"
    # RunTask names the refusing host by its ARN without the cluster segment.
    host_short = f"arn:aws:ecs:{ctx.region}:{ctx.account}:container-instance/{host_arn.rsplit('/', 1)[-1]}"
    got = [(f["arn"], f["reason"]) for f in over["failures"]]
    assert got == [(host_short, "RESOURCE:ENI")], (
        f"expected RESOURCE:ENI against the host's cluster-less ARN, got {over['failures']!r}")
    for status in ("RUNNING", "STOPPED"):
        left = ecs.list_tasks(cluster=cluster, startedBy="awsvpc-over", desiredStatus=status)["taskArns"]
        assert left == [], f"the refused RunTask left {status} tasks: {left!r}"

    bridged = ecs.run_task(cluster=cluster, taskDefinition=bridge_def, launchType="EC2", count=1,
                           startedBy="bridge")
    assert bridged["failures"] == [], f"a bridge task was refused on the host: {bridged['failures']!r}"
    assert [t["containerInstanceArn"] for t in bridged["tasks"]] == [host_arn], (
        f"the bridge task did not land on the host: {bridged['tasks']!r}")
    assert all(re.fullmatch(task_shape, t["taskArn"]) for t in bridged["tasks"]), (
        f"the bridge task ARN is not arn:aws:ecs:<region>:<account>:task/<cluster>/<id>: {bridged['tasks']!r}")

    placed = [t["taskArn"] for t in at_limit["tasks"] + bridged["tasks"]]
    described = ecs.describe_tasks(cluster=cluster, tasks=placed)
    assert described["failures"] == [], f"DescribeTasks failed for placed tasks: {described['failures']!r}"
    assert sorted(t["taskArn"] for t in described["tasks"]) == sorted(placed), (
        f"DescribeTasks does not return the {len(placed)} placed tasks: {described['tasks']!r}")
    assert [t["containerInstanceArn"] for t in described["tasks"]] == [host_arn] * len(placed), (
        f"DescribeTasks does not show every placed task on the host: {described['tasks']!r}")

    _drain_tasks(ecs, cluster, _budget_s(ctx, 240))
    _deregister_host(ecs, cluster, host_arn)
    _terminate_host(ec2, instance_id, _budget_s(ctx, 300))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
