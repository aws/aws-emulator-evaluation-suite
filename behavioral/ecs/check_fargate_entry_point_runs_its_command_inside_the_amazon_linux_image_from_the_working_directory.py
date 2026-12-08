"""fargate-entry-point-runs-its-command-inside-the-amazon-linux-image-from-the-working-directory."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fargate-entry-point-runs-its-command-inside-the-amazon-linux-image-from-the-working-directory"
GROUP = "container-execution"
SERVICES = ["ecs"]

_IMAGE = (
    "public.ecr.aws/amazonlinux/amazonlinux@sha256:"
    "1b4cbf81f06491f51cddca73e29674e2003430a4a158ed2f40d627c0a9fd95e2"
)
_CONTAINER = "shell"
_STREAM_PREFIX = "entry"
#: Prints the working directory before and after a cd, then $0, $HOME and the image's OS name.
_SCRIPT = "pwd && cd /tmp && pwd && echo $0 $HOME && cat /etc/os-release | head -1"
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap_s: float) -> float:
    """Seconds a wait may take: ``cap_s``, cut to what the runner leaves the check."""
    left = ctx.time_left()
    return cap_s if left is None else max(0.0, min(cap_s, left - 20.0))


def _free_blocks(ec2, vpc_id: str, vpc_cidr: str, seed: str) -> list[str]:
    """Candidate /28 blocks inside the VPC that no subnet there overlaps, starting at ``seed``."""
    used = [
        ipaddress.ip_network(s["CidrBlock"])
        for page in ec2.get_paginator("describe_subnets").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
        )
        for s in page["Subnets"]
    ]
    blocks = list(ipaddress.ip_network(vpc_cidr).subnets(new_prefix=28))
    start = int(hashlib.sha256(seed.encode()).hexdigest(), 16) % len(blocks)
    ordered = blocks[start:] + blocks[:start]
    return [str(b) for b in ordered if not any(b.overlaps(u) for u in used)][:5]


def _own_subnet(ctx, ec2, name: str) -> tuple[str, str]:
    """A public subnet of the check's own inside the run's VPC, plus a group with no inbound rule."""
    net = ctx.network()
    vpc_id = net.vpc_id
    zone = sorted(net.subnets)[0]
    subnet_id = None
    for cidr in _free_blocks(ec2, vpc_id, net.cidr, name):
        try:
            subnet_id = ec2.create_subnet(
                VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
                TagSpecifications=[{"ResourceType": "subnet",
                                    "Tags": _TAG + [{"Key": "Name", "Value": name}]}],
            )["Subnet"]["SubnetId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSubnet.Conflict":
                raise
    assert subnet_id, f"no free /28 left in the VPC's {net.cidr!r} for the task's subnet"
    ctx.on_cleanup(lambda sid=subnet_id: _delete_after_enis(ctx, ec2, "subnet-id", sid,
                                                            lambda: ec2.delete_subnet(SubnetId=sid)))
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real task group with no inbound rule", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(lambda gid=sg_id: _delete_after_enis(ctx, ec2, "group-id", gid,
                                                        lambda: ec2.delete_security_group(GroupId=gid)))
    inbound = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]["IpPermissions"]
    assert inbound == [], f"a new security group came with inbound rules: {inbound!r}"
    return subnet_id, sg_id


def _delete_after_enis(ctx, ec2, key: str, value: str, delete) -> None:
    """Wait until no network interface uses the subnet or group, then delete it once."""
    deadline = time.monotonic() + _left(ctx, 300.0)
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": key, "Values": [value]}])["NetworkInterfaces"]
        if not enis:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(enis)} network interface(s) still hold the {key} filter value")
        time.sleep(2)
    _teardown(delete, "InvalidSubnetID.NotFound", "InvalidGroup.NotFound")()


def _execution_role(ctx, iam, name: str, log_group_arn: str) -> str:
    """A task execution role allowed only to write into the check's own log group."""
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]

    def drop() -> None:
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="logs"),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop)
    iam.put_role_policy(RoleName=name, PolicyName="logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"{log_group_arn}:*"}]}))
    return arn


def _register(ctx, ecs, family: str, role_arn: str, log_group: str) -> str:
    """A Fargate task definition whose entry point is a shell running one command string."""
    container = {
        "name": _CONTAINER, "image": _IMAGE, "essential": True,
        "entryPoint": ["/bin/sh", "-c"], "command": [_SCRIPT], "workingDirectory": "/var",
        "logConfiguration": {"logDriver": "awslogs", "options": {
            "awslogs-group": log_group, "awslogs-region": ctx.region,
            "awslogs-stream-prefix": _STREAM_PREFIX}},
    }
    arn = ecs.register_task_definition(
        family=family, requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
        cpu="256", memory="512", executionRoleArn=role_arn,
        runtimePlatform={"cpuArchitecture": "X86_64", "operatingSystemFamily": "LINUX"},
        containerDefinitions=[container], tags=[{"key": "sim2real", "value": CHECK}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda a=arn: _retire(ecs, a))
    return arn


def _retire(ecs, arn: str) -> None:
    """Deregister a revision, then delete it."""
    ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise AssertionError(f"task definition delete failed: {failures!r}")


def _run_task(ecs, cluster: str, task_def: str, subnet_id: str, sg_id: str) -> dict:
    """RunTask, retried while IAM has not yet let ECS assume the new execution role."""
    for attempt in range(10):
        try:
            return ecs.run_task(
                cluster=cluster, taskDefinition=task_def, launchType="FARGATE", count=1,
                networkConfiguration={"awsvpcConfiguration": {
                    "subnets": [subnet_id], "securityGroups": [sg_id],
                    "assignPublicIp": "ENABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ClientException" and err.get("Message", "").startswith(
                "ECS was unable to assume the role")
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("RunTask retries exhausted")


def _stop_and_wait(ctx, ecs, cluster: str, task_arn: str) -> None:
    """Stop the task if it still runs, and wait until it reads STOPPED."""
    ecs.stop_task(cluster=cluster, task=task_arn, reason="sim2real cleanup")
    _wait_stopped(ctx, ecs, cluster, task_arn, 300.0)


def _wait_stopped(ctx, ecs, cluster: str, task_arn: str, cap_s: float) -> dict:
    deadline = time.monotonic() + _left(ctx, cap_s)
    while True:
        task = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])["tasks"][0]
        if task["lastStatus"] == "STOPPED":
            return task
        if time.monotonic() > deadline:
            raise AssertionError(f"task still {task['lastStatus']!r} when the wait ran out")
        time.sleep(2)


def _read_stream(logs, group: str, stream: str) -> list[str]:
    """Every message in ``stream`` in timestamp order; none while the stream does not exist yet."""
    try:
        events = logs.get_log_events(logGroupName=group, logStreamName=stream,
                                     startFromHead=True)["events"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return []
    return [e["message"] for e in events]


def _settled_lines(ctx, logs, group: str, stream: str, count: int) -> list[str]:
    """The stream of a stopped task once it holds ``count`` lines and a later read still agrees."""
    deadline = time.monotonic() + _left(ctx, 120.0)
    previous = None
    while True:
        lines = _read_stream(logs, group, stream)
        if len(lines) >= count and lines == previous:
            return lines
        if time.monotonic() > deadline:
            raise AssertionError(f"stream held {lines!r}, not {count} settled lines")
        previous = lines
        time.sleep(5)


# timing:real-time — workflow: 30 s https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-lifecycle-explanation.html
@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """An entryPoint of /bin/sh -c runs the command string inside the Amazon Linux image, starting in
    workingDirectory: its output reaches awslogs and the task stops as EssentialContainerExited, 0.

    Reference: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_definition_parameters.html
    """
    ecs = ctx.client("ecs")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-ecsentry-")

    log_group = f"/sim2real/ecs/{name}"
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=log_group),
                             "ResourceNotFoundException"))
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"
    role_arn = _execution_role(ctx, iam, name, group_arn)
    subnet_id, sg_id = _own_subnet(ctx, ec2, name)

    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ecs.delete_cluster(cluster=name), "ClusterNotFoundException"))

    task_def = _register(ctx, ecs, name, role_arn, log_group)
    started = _run_task(ecs, name, task_def, subnet_id, sg_id)
    assert started["failures"] == [], f"RunTask reported failures: {started['failures']!r}"
    assert len(started["tasks"]) == 1, f"RunTask started {len(started['tasks'])} tasks, expected 1"
    task_arn = started["tasks"][0]["taskArn"]
    ctx.on_cleanup(lambda: _stop_and_wait(ctx, ecs, name, task_arn))
    arn_shape = rf"arn:aws:ecs:{re.escape(ctx.region)}:{ctx.account}:task/{re.escape(name)}/[0-9a-f]{{32}}"
    assert re.fullmatch(arn_shape, task_arn), f"task ARN is not in the cluster-scoped form: {task_arn!r}"
    task_id = task_arn.rsplit("/", 1)[1]

    stopped = _wait_stopped(ctx, ecs, name, task_arn, 420.0)
    assert stopped.get("stopCode") == "EssentialContainerExited", (
        f"stopCode {stopped.get('stopCode')!r}, expected 'EssentialContainerExited'"
    )
    containers = stopped["containers"]
    assert [c["name"] for c in containers] == [_CONTAINER], f"containers {containers!r}"
    assert containers[0].get("exitCode") == 0, (
        f"container exit code {containers[0].get('exitCode')!r}, expected 0"
    )

    expected = ["/var", "/tmp", "/bin/sh /root", 'NAME="Amazon Linux"']
    lines = _settled_lines(ctx, logs, log_group, f"{_STREAM_PREFIX}/{_CONTAINER}/{task_id}",
                           len(expected))
    assert lines == expected, (
        f"the stream holds {lines!r}, expected exactly these lines in order: {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
