"""awsvpc-run-task-on-m6g-12xlarge-refuses-the-copy-past-its-seven-eni-slots."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "awsvpc-run-task-on-m6g-12xlarge-refuses-the-copy-past-its-seven-eni-slots"
GROUP = "task-placement"
SERVICES = ["ecs"]

# large-instance: the asserted limit is this type's own documented task count; one host, minutes
_HOST_TYPE = "m6g.12xlarge"
_ENI_TASK_SLOTS = 7
_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/arm64/recommended/image_id"
_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda"
)
_COPY_CPU = 128
_COPY_MEMORY = 256
_TAG = [{"Key": "sim2real", "Value": "eni-slots-m6g-12xlarge"}]
_WAIT_CEILING_S = 1200


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it names a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, want_s: float) -> float:
    """``want_s`` seconds, trimmed to what the check has left."""
    left = ctx.time_left()
    want_s = min(want_s, _WAIT_CEILING_S)
    return want_s if left is None else max(1.0, min(want_s, left - 120))


def _poll(read, ready, *, budget_s: float, what: str):
    """Read until ``ready`` accepts the answer; fail naming ``what`` and the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if ready(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {answer!r}")
        time.sleep(2)


def _host_role_policy() -> str:
    """What the container agent needs to register, poll and report task state."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeTags",
                "ecs:DeregisterContainerInstance",
                "ecs:DiscoverPollEndpoint",
                "ecs:Poll",
                "ecs:RegisterContainerInstance",
                "ecs:StartTelemetrySession",
                "ecs:Submit*",
                "ecs:TagResource",
                "ecs:UpdateContainerInstancesState",
            ],
            "Resource": "*",
        }],
    })


def _host_profile(ctx, iam) -> str:
    """A role and instance profile of the check's own for the container instance."""
    name = ctx.unique_name("sim2real-enislot-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=_host_role_policy())
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"), "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=_TAG)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity"))
    return arn


def _remove_cluster(ecs, cluster: str) -> None:
    """Delete the cluster, waiting a bounded while for ECS to release its instance and tasks."""
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            busy = ("ClusterContainsContainerInstancesException", "ClusterContainsTasksException")
            if code not in busy or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 30))


def _remove_group(ec2, group_id: str) -> None:
    """Delete the security group once the task interfaces that used it are gone."""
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


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _deregister_host(ecs, cluster: str, ci_arn: str) -> None:
    found = ecs.describe_container_instances(cluster=cluster, containerInstances=[ci_arn])
    if any(c["status"] != "INACTIVE" for c in found["containerInstances"]):
        ecs.deregister_container_instance(cluster=cluster, containerInstance=ci_arn, force=True)


def _stop_all(ecs, cluster: str) -> None:
    """Stop every task of the cluster and wait until each one reports STOPPED."""
    arns = ecs.list_tasks(cluster=cluster, desiredStatus="RUNNING")["taskArns"]
    for arn in arns:
        ecs.stop_task(cluster=cluster, task=arn, reason="check finished")
    if arns:
        _poll(lambda: [t["lastStatus"] for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]],
              lambda seen: len(seen) == len(arns) and set(seen) == {"STOPPED"},
              budget_s=300, what="the cluster's tasks to stop")


def _drop_family(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _resource(ci, name: str, which: str) -> int:
    return next(r["integerValue"] for r in ci[which] if r["name"] == name)


def _instance_suffix(ci_arn: str) -> str:
    """The container instance ARN with the cluster segment dropped, as ``failures[].arn`` names it."""
    head, _, rest = ci_arn.partition(":container-instance/")
    return f"{head}:container-instance/{rest.rsplit('/', 1)[-1]}"


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An m6g.12xlarge container instance, with the awsvpcTrunking setting effectively disabled, holds
    seven awsvpc tasks: RunTask places those copies and reports RESOURCE:ENI for the eighth, while
    CPU and memory still have room.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/eni-trunking-supported-instance-types.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")

    trunking = ecs.list_account_settings(name="awsvpcTrunking", effectiveSettings=True)["settings"]
    assert [(t["name"], t["value"]) for t in trunking] == [("awsvpcTrunking", "disabled")], (
        f"the untrunked ENI limit holds only while awsvpcTrunking is disabled; effective setting {trunking!r}")

    cluster = ctx.unique_name("sim2real-enislot-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": "sim2real", "value": "eni-slots-m6g-12xlarge"}])
    ctx.on_cleanup(lambda: _remove_cluster(ecs, cluster))

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_HOST_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_HOST_TYPE}: {net.availability_zones!r}"
    subnet = net.subnets[zones[0]]

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-enislot-"), Description="sim2real awsvpc tasks, no ingress",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _remove_group(ec2, group))

    profile = _host_profile(ctx, ctx.client("iam"))
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    user_data = base64.b64encode(f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n".encode())
    for attempt in range(10):
        try:
            launched = ec2.run_instances(
                ImageId=image_id, InstanceType=_HOST_TYPE, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Arn": profile}, SubnetId=subnet, SecurityGroupIds=[group],
                UserData=user_data.decode(),
                TagSpecifications=[{"ResourceType": "instance", "Tags": _TAG + [{"Key": "Name", "Value": cluster}]}],
            )
            break
        except ClientError as exc:
            # A just-created instance profile is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    def joined():
        arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
        if not arns:
            return None
        found = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"]
        return next((c for c in found if c["ec2InstanceId"] == instance_id
                     and c["status"] == "ACTIVE" and c["agentConnected"]), None)

    host = _poll(joined, lambda c: c is not None, budget_s=_budget(ctx, 600),
                 what=f"the {_HOST_TYPE} host to join the cluster")
    host_arn = host["containerInstanceArn"]
    ctx.on_cleanup(lambda: _deregister_host(ecs, cluster, host_arn))

    family = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-enislot-"),
        requiresCompatibilities=["EC2"],
        networkMode="awsvpc",
        containerDefinitions=[{
            "name": "idle", "image": _IMAGE, "command": ["sleep", "900"],
            "cpu": _COPY_CPU, "memory": _COPY_MEMORY, "essential": True,
        }],
        tags=[{"key": "sim2real", "value": "eni-slots-m6g-12xlarge"}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_family(ecs, family), "ClientException"))

    placement = {"awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [group]}}
    marker = "sim2real-enislot"
    first = ecs.run_task(cluster=cluster, taskDefinition=family, launchType="EC2",
                         count=_ENI_TASK_SLOTS + 1, networkConfiguration=placement, startedBy=marker)
    ctx.on_cleanup(lambda: _stop_all(ecs, cluster))
    placed = [t["taskArn"] for t in first["tasks"]]
    assert len(placed) == _ENI_TASK_SLOTS, (
        f"{_HOST_TYPE} without trunking holds {_ENI_TASK_SLOTS} awsvpc tasks; RunTask placed {first['tasks']!r}")
    assert [t["containerInstanceArn"] for t in first["tasks"]] == [host_arn] * _ENI_TASK_SLOTS, (
        f"the placed copies should sit on the only container instance: {first['tasks']!r}")
    assert [(f.get("arn"), f.get("reason")) for f in first["failures"]] == [
        (_instance_suffix(host_arn), "RESOURCE:ENI")], (
        f"expected one RESOURCE:ENI failure naming the instance for the extra copy, got {first['failures']!r}")

    second = ecs.run_task(cluster=cluster, taskDefinition=family, launchType="EC2", count=1,
                          networkConfiguration=placement, startedBy=marker)
    assert second["tasks"] == [], f"a further copy found an ENI slot that is taken: {second['tasks']!r}"
    assert [(f.get("arn"), f.get("reason")) for f in second["failures"]] == [
        (_instance_suffix(host_arn), "RESOURCE:ENI")], (
        f"a lone copy on the full instance should be refused RESOURCE:ENI, got {second['failures']!r}")

    listed = _poll(lambda: ecs.list_tasks(cluster=cluster, startedBy=marker)["taskArns"],
                   lambda arns: sorted(arns) == sorted(placed), budget_s=_budget(ctx, 60),
                   what="only the placed copies to list")
    assert sorted(listed) == sorted(placed), f"expected exactly the placed copies to list, got {listed!r}"

    now = ecs.describe_container_instances(cluster=cluster, containerInstances=[host_arn])["containerInstances"][0]
    cpu_left = _resource(now, "CPU", "remainingResources")
    memory_left = _resource(now, "MEMORY", "remainingResources")
    assert cpu_left >= _COPY_CPU and memory_left >= _COPY_MEMORY, (
        f"the refusal must come from the ENI slot alone, yet only {cpu_left} CPU units and "
        f"{memory_left} MiB remain for a {_COPY_CPU}-unit, {_COPY_MEMORY} MiB copy")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
