"""start-task-reports-resource-memory-for-the-full-instance-beside-a-task-on-the-free-one."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-task-reports-resource-memory-for-the-full-instance-beside-a-task-on-the-free-one"
GROUP = "partial-batch"
SERVICES = ["ecs"]

_OWNER = [{"Key": "sim2real", "Value": CHECK}]
_ECS_OWNER = [{"key": "sim2real", "value": CHECK}]
_AMI_PARAMETER = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"
_SLEEP_IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
                "2a72550bb0fa21f562db34ad3ed2813f388a20a82cb38fafa9f040078f1cda76")
_AGENT_CALLS = [
    "ec2:DescribeTags",
    "ecs:DeregisterContainerInstance",
    "ecs:DiscoverPollEndpoint",
    "ecs:Poll",
    "ecs:RegisterContainerInstance",
    "ecs:StartTelemetrySession",
    "ecs:SubmitContainerStateChange",
    "ecs:SubmitTaskStateChange",
    "ecs:UpdateContainerInstancesState",
]


def _gone_ok(undo, *gone: str):
    """A cleanup that runs ``undo`` and returns quietly only on the resource's own not-found codes."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return cleanup


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120))


def _until(read, ready, *, budget_s: float, label: str):
    """Read until ``ready(value)`` holds; the pause starts at 2 s and grows to 15 s."""
    stop_at = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() + pause > stop_at:
            raise AssertionError(f"{label}: not reached in {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _agent_profile(ctx, iam) -> str:
    """A role and instance profile holding only the container agent's calls; the profile name."""
    name = ctx.unique_name("sim2real-ecsst-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_OWNER)
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": _AGENT_CALLS, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="container-agent", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="container-agent"),
                            "NoSuchEntity"))
    iam.create_instance_profile(InstanceProfileName=name, Tags=_OWNER)
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_gone_ok(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
                            "NoSuchEntity"))
    return name


def _remove_cluster(ecs, cluster: str) -> None:
    """Delete the cluster, waiting out the moments its stopped tasks and instances still hold it."""
    pause = 2.0
    for attempt in range(8):
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as exc:
            held = exc.response["Error"]["Code"] in ("ClusterContainsContainerInstancesException",
                                                     "ClusterContainsTasksException")
            if not held or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _sleeper(ctx, ecs, memory: int) -> str:
    """An EC2 task definition of one sleeping container reserving ``memory`` MiB; its ARN."""
    arn = ecs.register_task_definition(
        family=ctx.unique_name("sim2real-ecsst-mem-"), requiresCompatibilities=["EC2"], networkMode="bridge",
        containerDefinitions=[{"name": "idle", "image": _SLEEP_IMAGE, "essential": True, "cpu": 32,
                               "memory": memory, "command": ["sleep", "1200"]}],
        tags=_ECS_OWNER,
    )["taskDefinition"]["taskDefinitionArn"]

    def retire() -> None:
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(retire)
    return arn


def _end_instance(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    _until(lambda: ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]["Name"],
           lambda state: state == "terminated", budget_s=420, label=f"instance {iid} terminated")


def _boot_hosts(ctx, ec2, ssm, profile: str, cluster: str, count: int) -> list:
    """``count`` tagged t3.micro instances told to join ``cluster``; their ids in launch order."""
    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers t3.micro: {net.availability_zones!r}"
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    boot = f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n"
    ids = []
    for _ in range(count):
        pause = 2.0
        for attempt in range(10):
            try:
                iid = ec2.run_instances(
                    ImageId=image, InstanceType="t3.micro", MinCount=1, MaxCount=1,
                    IamInstanceProfile={"Name": profile}, UserData=boot,
                    NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": net.subnets[zones[0]],
                                        "Groups": [net.security_group_id], "AssociatePublicIpAddress": True}],
                    MetadataOptions={"HttpTokens": "required"},
                    InstanceInitiatedShutdownBehavior="terminate",
                    TagSpecifications=[{"ResourceType": "instance", "Tags": _OWNER},
                                       {"ResourceType": "volume", "Tags": _OWNER}],
                )["Instances"][0]["InstanceId"]
                break
            except ClientError as exc:
                # EC2 refuses a just-created instance profile until IAM has propagated it.
                if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                    raise
                time.sleep(pause)
                pause = min(pause * 2, 20.0)
        ctx.on_cleanup(_gone_ok(lambda i=iid: _end_instance(ec2, i), "InvalidInstanceID.NotFound"))
        assert re.fullmatch(r"i-[0-9a-f]+", iid), (
            f"RunInstances returned an instance id not of the form i-<hex> ({len(iid)} characters)")
        ids.append(iid)
    return ids


def _registered(ctx, ecs, cluster: str, ids: list) -> list:
    """The ACTIVE, connected container instance of each EC2 id, in the order of ``ids``."""

    def read() -> dict:
        arns = [a for page in ecs.get_paginator("list_container_instances").paginate(cluster=cluster)
                for a in page["containerInstanceArns"]]
        if not arns:
            return {}
        found = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)["containerInstances"]
        return {c["ec2InstanceId"]: c for c in found if c["status"] == "ACTIVE" and c["agentConnected"]}

    joined = _until(read, lambda seen: all(i in seen for i in ids), budget_s=_cap(ctx, 540),
                    label="every instance registered with the cluster")
    hosts = [joined[i] for i in ids]
    for host in hosts:
        ctx.on_cleanup(_gone_ok(lambda a=host["containerInstanceArn"]: ecs.deregister_container_instance(
            cluster=cluster, containerInstance=a, force=True), "ClusterNotFoundException"))
    return hosts


def _memory(host: dict, which: str) -> int:
    return next(r["integerValue"] for r in host[which] if r["name"] == "MEMORY")


def _read_host(ecs, cluster: str, arn: str) -> dict:
    return ecs.describe_container_instances(cluster=cluster, containerInstances=[arn])["containerInstances"][0]


def _shaped(ctx, cluster: str, kind: str, arn: str) -> str:
    """``arn`` after asserting it is an ECS ``kind`` ARN of this account, Region and cluster."""
    pattern = rf"arn:[^:]+:ecs:{re.escape(ctx.region)}:{ctx.account}:{kind}/{re.escape(cluster)}/[0-9a-f]+"
    assert re.fullmatch(pattern, arn), (
        f"expected a {kind} ARN of this account, Region and cluster; got {arn.count(':')} colons, "
        f"{arn.count('/')} slashes")
    return arn


def _without_cluster(ci_arn: str) -> str:
    """``failures[].arn`` names a container instance with no cluster segment: ``.../container-instance/<id>``."""
    head, _, tail = ci_arn.partition(":container-instance/")
    return f"{head}:container-instance/{tail.split('/')[-1]}"


def _short_of(ci_arn: str, requested: int, available: int) -> dict:
    """The failures[] entry StartTask writes for an instance without ``requested`` MiB free."""
    return {"arn": _without_cluster(ci_arn), "reason": "RESOURCE:MEMORY",
            "detail": f"Insufficient memory available ({requested} requested, {available} available)."}


def _start(ctx, ecs, cluster: str, definition: str, targets: list, marker: str) -> dict:
    out = ecs.start_task(cluster=cluster, taskDefinition=definition, containerInstances=targets,
                         startedBy=marker)
    for task in out["tasks"]:
        ctx.on_cleanup(lambda a=task["taskArn"]: ecs.stop_task(cluster=cluster, task=a))
    for task in out["tasks"]:
        _shaped(ctx, cluster, "task", task["taskArn"])
    return out


def _by_marker(ecs, cluster: str, marker: str) -> list:
    return sorted(a for page in ecs.get_paginator("list_tasks").paginate(cluster=cluster, startedBy=marker)
                  for a in page["taskArns"])


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartTask on two instances, one whose memory is reserved, starts the task on the other and
    reports the full one as RESOURCE:MEMORY; once that memory is released and the first task holds
    the other instance, the identical call swaps which entry starts and which is refused."""
    ecs, ec2 = ctx.client("ecs"), ctx.client("ec2")
    profile = _agent_profile(ctx, ctx.client("iam"))
    cluster = ctx.unique_name("sim2real-ecsst-")
    ecs.create_cluster(clusterName=cluster, tags=_ECS_OWNER)
    ctx.on_cleanup(_gone_ok(lambda: _remove_cluster(ecs, cluster), "ClusterNotFoundException"))

    first, second = _registered(ctx, ecs, cluster, _boot_hosts(ctx, ec2, ctx.client("ssm"), profile, cluster, 2))
    first_arn = _shaped(ctx, cluster, "container-instance", first["containerInstanceArn"])
    second_arn = _shaped(ctx, cluster, "container-instance", second["containerInstanceArn"])
    smallest = min(_memory(first, "registeredResources"), _memory(second, "registeredResources"))
    wanted = smallest * 55 // 100
    task_definition = _sleeper(ctx, ecs, wanted)
    filler_definition = _sleeper(ctx, ecs, _memory(second, "registeredResources") - wanted + 64)

    filler = _start(ctx, ecs, cluster, filler_definition, [second_arn], "sim2real-filler")
    assert filler["failures"] == [] and len(filler["tasks"]) == 1, f"the filler did not start: {filler!r}"
    left_on_second = _memory(_read_host(ecs, cluster, second_arn), "remainingResources")
    assert left_on_second < wanted, (
        f"the filler left {left_on_second} MiB on the second instance, not less than the {wanted} MiB wanted")

    mixed = _start(ctx, ecs, cluster, task_definition, [first_arn, second_arn], "sim2real-mixed")
    assert [t["containerInstanceArn"] for t in mixed["tasks"]] == [first_arn], (
        f"expected exactly one task, on the first instance, got {mixed['tasks']!r}")
    assert mixed["failures"] == [_short_of(second_arn, wanted, left_on_second)], (
        f"expected the reserved instance refused as RESOURCE:MEMORY, got {mixed['failures']!r}")
    started = [t["taskArn"] for t in mixed["tasks"]]
    assert _by_marker(ecs, cluster, "sim2real-mixed") == started, (
        "ListTasks for the mixed call does not hold exactly the one task it started")
    assert _memory(_read_host(ecs, cluster, second_arn), "remainingResources") == left_on_second, (
        "the refused entry changed the reserved instance's remaining memory")

    ecs.stop_task(cluster=cluster, task=filler["tasks"][0]["taskArn"])
    full = _memory(second, "registeredResources")
    _until(lambda: _memory(_read_host(ecs, cluster, second_arn), "remainingResources"),
           lambda left: left == full, budget_s=_cap(ctx, 300), label="the filler's memory released")

    left_on_first = _memory(_read_host(ecs, cluster, first_arn), "remainingResources")
    assert left_on_first == _memory(first, "registeredResources") - wanted, (
        f"the first instance has {left_on_first} MiB left, not its registered memory less the started task's")
    swapped = _start(ctx, ecs, cluster, task_definition, [first_arn, second_arn], "sim2real-swapped")
    assert [t["containerInstanceArn"] for t in swapped["tasks"]] == [second_arn], (
        f"expected the identical call to start its task on the freed second instance, got {swapped['tasks']!r}")
    assert swapped["failures"] == [_short_of(first_arn, wanted, left_on_first)], (
        f"expected the first instance, now holding a task, refused as RESOURCE:MEMORY, got {swapped['failures']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
