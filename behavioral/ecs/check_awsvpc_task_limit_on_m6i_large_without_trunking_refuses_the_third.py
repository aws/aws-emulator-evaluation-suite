"""awsvpc-task-limit-on-m6i-large-without-trunking-refuses-the-third."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "awsvpc-task-limit-on-m6i-large-without-trunking-refuses-the-third"
GROUP = "task-placement"
SERVICES = ["ecs"]

HOST_TYPE = "m6i.large"
# The documented awsvpc task limit for this instance type without ENI trunking.
TASK_LIMIT = 2
TAG = {"Key": "sim2real", "Value": "eni-task-limit"}
# amazonlinux 2023, pinned by its manifest-list digest.
IMAGE = ("public.ecr.aws/amazonlinux/amazonlinux@sha256:"
         "3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda")
_HOST_JOIN_BUDGET_S = 600
_TASK_STATE_BUDGET_S = 300
_TEARDOWN_WAIT_S = 300


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own ``not_found`` codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, read, ok, *, budget_s: float, what: str):
    """Read, and back off from 2 s, until ``ok`` holds; raise naming ``what`` and the last read."""
    left = ctx.time_left()
    budget_s = budget_s if left is None else max(5.0, min(budget_s, left - 120))
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _retry_while(fn, codes: tuple, attempts: int = 8):
    """Call ``fn`` again with backoff while it answers one of ``codes`` (something still holds on)."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 30))
    return None


def _agent_role(ctx, iam) -> str:
    """A role and instance profile with just the calls an ECS container agent makes."""
    name = ctx.unique_name("sim2real-enihost-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    agent = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["ecs:RegisterContainerInstance", "ecs:DeregisterContainerInstance",
                   "ecs:DiscoverPollEndpoint", "ecs:Poll", "ecs:StartTelemetrySession",
                   "ecs:Submit*", "ecs:UpdateContainerInstancesState"],
        "Resource": "*"}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[TAG])
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="ecs-agent", PolicyDocument=json.dumps(agent))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="ecs-agent"), "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=[TAG])["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_instance_profile(InstanceProfileName=n),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.remove_role_from_instance_profile(InstanceProfileName=n, RoleName=n),
        "NoSuchEntity"))
    return arn


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": _TEARDOWN_WAIT_S // 2})


def _stop_all(ctx, ecs, cluster: str, arns: list) -> None:
    """Stop every task the check started and wait until each is STOPPED, its ENI released."""
    if not arns:
        return
    for arn in arns:
        try:
            ecs.stop_task(cluster=cluster, task=arn, reason="check finished")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException":
                raise
    _until(ctx, lambda: [t["lastStatus"] for t in ecs.describe_tasks(cluster=cluster, tasks=arns)["tasks"]],
           lambda st: len(st) == len(arns) and set(st) == {"STOPPED"},
           budget_s=_TEARDOWN_WAIT_S, what="every task STOPPED")


def _deregister(ecs, cluster: str, ci_arn: str) -> None:
    ecs.deregister_container_instance(cluster=cluster, containerInstance=ci_arn, force=True)


def _bare_instance_arn(ci_arn: str) -> str:
    """The container instance ARN as ``failures[].arn`` names it: no cluster segment."""
    prefix, _, path = ci_arn.partition(":container-instance/")
    return f"{prefix}:container-instance/{path.split('/')[-1]}"


def _run(ecs, cluster: str, taskdef: str, subnet: str, group: str, count: int, started_by: str):
    return ecs.run_task(
        cluster=cluster, taskDefinition=taskdef, launchType="EC2", count=count, startedBy=started_by,
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet], "securityGroups": [group], "assignPublicIp": "DISABLED"}})


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An m6i.large container instance without ENI trunking runs two awsvpc tasks; RunTask then refuses
    a third with RESOURCE:ENI and places nothing, and once one task stops the same call places it.
    """
    ecs, ec2, iam = ctx.client("ecs"), ctx.client("ec2"), ctx.client("iam")

    # The limit is the instance type's interface count less the primary interface.
    info = ec2.describe_instance_types(InstanceTypes=[HOST_TYPE])["InstanceTypes"][0]["NetworkInfo"]
    assert info["MaximumNetworkInterfaces"] - 1 == TASK_LIMIT, (
        f"{HOST_TYPE} reports {info['MaximumNetworkInterfaces']!r} interfaces, expected {TASK_LIMIT + 1}")

    net = ctx.network()
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [HOST_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {HOST_TYPE}: {net.availability_zones!r}"
    subnet = net.subnets[zones[0]]

    cluster = ctx.unique_name("sim2real-enilimit-")
    ecs.create_cluster(clusterName=cluster, tags=[{"key": TAG["Key"], "value": TAG["Value"]}])
    ctx.on_cleanup(_teardown(lambda: _retry_while(
        lambda: ecs.delete_cluster(cluster=cluster),
        ("ClusterContainsContainerInstancesException", "ClusterContainsTasksException")),
        "ClusterNotFoundException"))

    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-enilimit-"), VpcId=net.vpc_id,
        Description="sim2real awsvpc task limit, egress only",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [TAG]}])["GroupId"]
    # Task ENIs can outlive their STOPPED task briefly, holding the group.
    ctx.on_cleanup(_teardown(lambda g=group: _retry_while(
        lambda: ec2.delete_security_group(GroupId=g), ("DependencyViolation",)), "InvalidGroup.NotFound"))

    family = ctx.unique_name("sim2real-enilimit-")
    taskdef = ecs.register_task_definition(
        family=family, requiresCompatibilities=["EC2"], networkMode="awsvpc",
        containerDefinitions=[{"name": "hold", "image": IMAGE, "command": ["sleep", "3600"],
                               "cpu": 64, "memory": 128, "essential": True}],
        tags=[{"key": TAG["Key"], "value": TAG["Value"]}])["taskDefinition"]["taskDefinitionArn"]

    def _drop_taskdef(arn=taskdef):
        ecs.deregister_task_definition(taskDefinition=arn)
        ecs.delete_task_definitions(taskDefinitions=[arn])

    ctx.on_cleanup(_teardown(_drop_taskdef, "ClientException"))

    profile = _agent_role(ctx, iam)
    image_id = ctx.client("ssm").get_parameter(
        Name="/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id")["Parameter"]["Value"]
    user_data = base64.b64encode(
        f"#!/bin/bash\necho ECS_CLUSTER={cluster} >> /etc/ecs/ecs.config\n".encode()).decode()
    # A new instance profile is refused until IAM has propagated it.
    launched = _retry_while(lambda: ec2.run_instances(
        ImageId=image_id, InstanceType=HOST_TYPE, MinCount=1, MaxCount=1,
        IamInstanceProfile={"Arn": profile}, SubnetId=subnet, SecurityGroupIds=[group],
        UserData=user_data, TagSpecifications=[{"ResourceType": "instance", "Tags": [TAG]},
                                               {"ResourceType": "volume", "Tags": [TAG]}]),
        ("InvalidParameterValue",), attempts=10)
    instance_id = launched["Instances"][0]["InstanceId"]
    assert instance_id.startswith("i-"), f"instance id shape: {instance_id!r}"
    ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate(ec2, i), "InvalidInstanceID.NotFound"))

    def joined():
        arns = ecs.list_container_instances(cluster=cluster)["containerInstanceArns"]
        found = ecs.describe_container_instances(
            cluster=cluster, containerInstances=arns)["containerInstances"] if arns else []
        return [c for c in found if c["ec2InstanceId"] == instance_id
                and c["status"] == "ACTIVE" and c["agentConnected"]]

    host = _until(ctx, joined, bool, budget_s=_HOST_JOIN_BUDGET_S, what="the instance joins the cluster")[0]
    ci_arn = host["containerInstanceArn"]
    assert ci_arn.startswith("arn:") and ":container-instance/" in ci_arn, (
        f"container instance ARN shape: {ci_arn!r}")
    ctx.on_cleanup(_teardown(lambda a=ci_arn: _deregister(ecs, cluster, a), "InvalidParameterException"))

    attrs = {a["name"]: a.get("value") for a in host["attributes"]}
    assert attrs.get("ecs.instance-type") == HOST_TYPE, f"instance-type attribute: {attrs.get('ecs.instance-type')!r}"
    assert "ecs.capability.task-eni" in attrs, f"the host lacks task-eni: {sorted(attrs)!r}"

    started: list = []
    ctx.on_cleanup(lambda: _stop_all(ctx, ecs, cluster, list(started)))

    at_limit = _run(ecs, cluster, taskdef, subnet, group, TASK_LIMIT, "sim2real-at-limit")
    started.extend(t["taskArn"] for t in at_limit["tasks"])
    assert all(":task/" in a for a in started), f"task ARN shape: {started!r}"
    assert at_limit["failures"] == [], f"tasks at the limit were refused: {at_limit['failures']!r}"
    assert [t["containerInstanceArn"] for t in at_limit["tasks"]] == [ci_arn] * TASK_LIMIT, (
        f"expected {TASK_LIMIT} tasks on the only host, got {at_limit['tasks']!r}")

    held = list(started)
    running = _until(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=held)["tasks"],
                     lambda ts: len(ts) == TASK_LIMIT and all(t["lastStatus"] == "RUNNING" for t in ts),
                     budget_s=_TASK_STATE_BUDGET_S, what=f"{TASK_LIMIT} tasks RUNNING")
    enis = {d["value"] for t in running for a in t["attachments"]
            if a["type"] == "ElasticNetworkInterface" for d in a["details"] if d["name"] == "networkInterfaceId"}
    assert len(enis) == TASK_LIMIT, f"expected {TASK_LIMIT} distinct task ENIs, got {len(enis)}"

    over = _run(ecs, cluster, taskdef, subnet, group, 1, "sim2real-over-limit")
    started.extend(t["taskArn"] for t in over["tasks"])
    assert over["tasks"] == [], f"a task past the ENI limit was placed: {over['tasks']!r}"
    assert [(f["arn"], f["reason"]) for f in over["failures"]] == [(_bare_instance_arn(ci_arn), "RESOURCE:ENI")], (
        f"expected one RESOURCE:ENI failure naming the host, got {over['failures']!r}")
    leaked = ecs.list_tasks(cluster=cluster, startedBy="sim2real-over-limit")["taskArns"]
    assert leaked == [], f"the refused call left tasks behind: {len(leaked)}"

    # Freeing one interface lets the identical request place its task on the same host.
    ecs.stop_task(cluster=cluster, task=held[0], reason="free one interface")
    _until(ctx, lambda: ecs.describe_tasks(cluster=cluster, tasks=[held[0]])["tasks"][0]["lastStatus"],
           lambda s: s == "STOPPED", budget_s=_TASK_STATE_BUDGET_S, what="the freed task STOPPED")
    again = _run(ecs, cluster, taskdef, subnet, group, 1, "sim2real-over-limit")
    started.extend(t["taskArn"] for t in again["tasks"])
    assert all(":task/" in t["taskArn"] for t in again["tasks"]), f"task ARN shape: {again['tasks']!r}"
    assert again["failures"] == [], f"the request was refused after a task stopped: {again['failures']!r}"
    assert [t["containerInstanceArn"] for t in again["tasks"]] == [ci_arn], (
        f"expected the task on the host, got {again['tasks']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
