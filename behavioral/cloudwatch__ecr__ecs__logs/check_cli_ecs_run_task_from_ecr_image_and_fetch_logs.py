"""cli-ecs-run-task-from-ecr-image-and-fetch-logs."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import urllib.parse

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-ecs-run-task-from-ecr-image-and-fetch-logs"
GROUP = "cli-roundtrip"
SERVICES = ["cloudwatch", "ecr", "ecs", "logs"]

_MANAGED_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-marker"}


def _tags_kv() -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in _MANAGED_TAGS.items()]


def _ecs_tags_kv() -> list[dict[str, str]]:
    return [{"key": k, "value": v} for k, v in _MANAGED_TAGS.items()]


# The local docker daemon pulls the base image (busybox from ECR Public) itself; every
# ECR, ECS and CloudWatch Logs call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """Register a Fargate task def referencing a freshly-pushed ECR image, run it via the aws
    CLI, and fetch the container's stdout via CloudWatch Logs CLI commands, matching content."""
    require_tools("aws", "docker")

    ecs = ctx.client("ecs")
    ecr = ctx.client("ecr")
    logs = ctx.client("logs")

    marker = ctx.unique_name("sim2real-marker-")
    repo_name = ctx.unique_name("sim2real-repo-")
    log_group = "/sim2real/" + ctx.unique_name("ecs-")
    cluster_name = ctx.unique_name("sim2real-cluster-")
    role_name = ctx.unique_name("sim2real-exec-role-")
    family = ctx.unique_name("sim2real-taskdef-")
    container_name = "app"

    ecr.create_repository(repositoryName=repo_name, tags=_tags_kv())
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))

    image_info = _push_busybox_to_ecr(ctx, repo_name)

    logs.create_log_group(logGroupName=log_group, tags=dict(_MANAGED_TAGS))
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=log_group))

    role_arn = _create_execution_role(ctx, role_name)

    ecs.create_cluster(clusterName=cluster_name, tags=_ecs_tags_kv())
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=cluster_name))

    subnet_id, sg_id = _check_subnet_and_sg(ctx)

    register_resp = ecs.register_task_definition(
        family=family,
        requiresCompatibilities=["FARGATE"],
        networkMode="awsvpc",
        cpu="256",
        memory="512",
        executionRoleArn=role_arn,
        containerDefinitions=[
            {
                "name": container_name,
                "image": image_info["image_uri"],
                "essential": True,
                "command": ["sh", "-c", f"echo {marker}; sleep 3"],
                "logConfiguration": {
                    "logDriver": "awslogs",
                    "options": {
                        "awslogs-group": log_group,
                        "awslogs-region": ctx.region,
                        "awslogs-stream-prefix": "ecs",
                    },
                },
            }
        ],
        tags=_ecs_tags_kv(),
    )
    task_def_arn = register_resp["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, task_def_arn))

    task_arn = _run_task_with_role_retry(
        ctx, ecs, cluster_name, task_def_arn, subnet_id, sg_id, timeout_s=90.0
    )

    task_detail = _poll_until(
        lambda: (ecs.describe_tasks(cluster=cluster_name, tasks=[task_arn])["tasks"] or [None])[0],
        lambda t: t is not None and t.get("lastStatus") == "STOPPED",
        timeout_s=300.0,
        interval_s=10.0,
    )
    container_detail = task_detail["containers"][0]
    assert container_detail.get("exitCode") == 0, (
        f"container did not exit 0: {container_detail}"
    )

    task_id = task_arn.rsplit("/", 1)[-1]
    stream_name = f"ecs/{container_name}/{task_id}"

    events = _poll_until(
        lambda: _run_aws(
            ctx, "logs", "get-log-events",
            "--log-group-name", log_group,
            "--log-stream-name", stream_name,
            check=False,
        ),
        lambda resp: isinstance(resp, dict) and len(resp.get("events", [])) > 0,
        timeout_s=90.0,
        interval_s=5.0,
    )
    messages = [e["message"] for e in events["events"]]
    assert any(marker in m for m in messages), (
        f"marker {marker!r} not found in delivered log events: {messages}"
    )


def _run_shell(ctx, command, *, env_extra=None, timeout_s=60.0, check=True, cwd=None):
    ctx.verify_account_safety()
    env = ctx.subprocess_env()
    if env_extra:
        env.update(env_extra)
    result = subprocess.run(
        command,
        shell=isinstance(command, str),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        cwd=cwd,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={result.returncode}):\n  cmd: {command}\n"
            f"  stderr: {result.stderr[-500:]}"
        )
    return result


def _run_script(ctx, script: str, *, timeout_s=120.0, check=True, env_extra=None):
    with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) as f:
        f.write("#!/bin/bash\nset -euo pipefail\n")
        f.write(script)
        script_path = f.name
    try:
        os.chmod(script_path, 0o755)
        return _run_shell(ctx, ["bash", script_path], timeout_s=timeout_s, check=check, env_extra=env_extra)
    finally:
        os.unlink(script_path)


def _run_aws(ctx, *args: str, timeout_s=30.0, check=True):
    proc = _run_shell(ctx, ["aws", "--output", "json", *args], timeout_s=timeout_s, check=check)
    if not proc.stdout.strip():
        return {}
    try:
        return json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        return proc.stdout.strip()


def _poll_until(probe, predicate, timeout_s: float, interval_s: float):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last observed: {last}")


def _push_busybox_to_ecr(ctx, repo_name: str) -> dict:
    ecr = ctx.client("ecr")
    region = ctx.region
    repo_uri = ecr.describe_repositories(repositoryNames=[repo_name])["repositories"][0]["repositoryUri"]
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo_uri.split("/")[0])).netloc
    tag = "sim2real"
    image_uri = f"{registry}/{repo_uri.split('/', 1)[1]}:{tag}"
    _run_script(
        ctx,
        (
            'aws ecr get-login-password --region "$REGION" | '
            'docker login --username AWS --password-stdin "$REGISTRY"\n'
            'docker pull public.ecr.aws/docker/library/busybox:latest\n'
            'docker tag public.ecr.aws/docker/library/busybox:latest "$IMAGE_URI"\n'
            'docker push "$IMAGE_URI"\n'
        ),
        timeout_s=240.0,
        env_extra={"REGION": region, "REGISTRY": registry, "IMAGE_URI": image_uri},
    )
    digest = ecr.describe_images(repositoryName=repo_name, imageIds=[{"imageTag": tag}])["imageDetails"][0][
        "imageDigest"
    ]
    return {"repo_uri": repo_uri, "tag": tag, "image_uri": image_uri, "digest": digest}


def _create_execution_role(ctx, role_name: str) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_tags_kv()
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    iam.attach_role_policy(
        RoleName=role_name,
        PolicyArn="arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy",
    )
    ctx.on_cleanup(
        lambda: iam.detach_role_policy(
            RoleName=role_name, PolicyArn="arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
        )
    )
    # IAM propagation: poll get_role until readable back (does not guarantee cross-service
    # assume-role propagation, hence the retry-on-run_task fallback below).
    _poll_until(
        lambda: iam.get_role(RoleName=role_name),
        lambda resp: resp["Role"]["Arn"] == role_arn,
        timeout_s=20.0,
        interval_s=2.0,
    )
    return role_arn


def _check_subnet_and_sg(ctx):
    net = _create_network(ctx, n_subnets=1)
    return net["subnet_id"], net["sg_id"]


def _create_network(ctx, n_subnets: int = 1) -> dict:
    """A VPC this check owns: public subnets behind an internet gateway (Fargate pulls the image
    over a public IP) and a security group with only the default allow-all egress rule. One
    cleanup tears the whole network down in dependency order, retrying while ECS still holds
    task ENIs in it."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-net-")

    def tag(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "true"}]}]

    net: dict = {"subnet_ids": []}
    net["vpc_id"] = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=tag("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_network(ctx, net))
    ec2.get_waiter("vpc_available").wait(VpcIds=[net["vpc_id"]], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    net["igw_id"] = ec2.create_internet_gateway(TagSpecifications=tag("internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=net["igw_id"], VpcId=net["vpc_id"])
    net["igw_attached"] = True
    net["rt_id"] = ec2.create_route_table(VpcId=net["vpc_id"], TagSpecifications=tag("route-table"))[
        "RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=net["rt_id"], DestinationCidrBlock="0.0.0.0/0", GatewayId=net["igw_id"])
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]]
    if len(zones) < n_subnets:
        raise AssertionError(f"need {n_subnets} availability zones, the region offers {zones}")
    for i, zone in enumerate(sorted(zones)[:n_subnets]):
        subnet_id = ec2.create_subnet(
            VpcId=net["vpc_id"], CidrBlock=f"10.77.{i}.0/24", AvailabilityZone=zone, TagSpecifications=tag("subnet")
        )["Subnet"]["SubnetId"]
        net["subnet_ids"].append(subnet_id)
        ec2.modify_subnet_attribute(SubnetId=subnet_id, MapPublicIpOnLaunch={"Value": True})
        ec2.associate_route_table(RouteTableId=net["rt_id"], SubnetId=subnet_id)
    net["subnet_id"] = net["subnet_ids"][0]
    net["sg_id"] = ec2.create_security_group(
        GroupName=name, Description="sim2real check network", VpcId=net["vpc_id"], TagSpecifications=tag("security-group")
    )["GroupId"]
    return net


def _delete_network(ctx, net: dict, timeout_s: float = 900.0) -> None:
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + timeout_s

    def retrying(fn, **kwargs):
        while True:
            try:
                fn(**kwargs)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                    return
                if code != "DependencyViolation" or time.monotonic() > deadline:
                    raise
            time.sleep(15)

    if net.get("sg_id"):
        retrying(ec2.delete_security_group, GroupId=net["sg_id"])
    for subnet_id in net["subnet_ids"]:
        retrying(ec2.delete_subnet, SubnetId=subnet_id)
    if net.get("rt_id"):
        retrying(ec2.delete_route_table, RouteTableId=net["rt_id"])
    if net.get("igw_attached"):
        retrying(ec2.detach_internet_gateway, InternetGatewayId=net["igw_id"], VpcId=net["vpc_id"])
    if net.get("igw_id"):
        retrying(ec2.delete_internet_gateway, InternetGatewayId=net["igw_id"])
    retrying(ec2.delete_vpc, VpcId=net["vpc_id"])


def _run_task_with_role_retry(ctx, ecs, cluster_name, task_def_arn, subnet_id, sg_id, timeout_s: float) -> str:
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    last_error = None
    while time.monotonic() < deadline:
        try:
            resp = ecs.run_task(
                cluster=cluster_name,
                taskDefinition=task_def_arn,
                launchType="FARGATE",
                networkConfiguration={
                    "awsvpcConfiguration": {
                        "subnets": [subnet_id],
                        "securityGroups": [sg_id],
                        "assignPublicIp": "ENABLED",
                    }
                },
                count=1,
            )
            failures = resp.get("failures", [])
            if failures:
                last_error = failures
                time.sleep(5.0)
                continue
            return resp["tasks"][0]["taskArn"]
        except ClientError as err:
            code = err.response["Error"]["Code"]
            message = err.response["Error"].get("Message", "")
            if code in ("InvalidParameterException", "ClientException") and "assume" in message.lower():
                last_error = message
                time.sleep(5.0)
                continue
            raise
    raise AssertionError(f"run_task never succeeded within {timeout_s}s; last error: {last_error}")


def _retire_task_definition(ecs, task_definition: str) -> None:
    """Deregister a task definition revision, then delete it: a deregistered revision stays
    INACTIVE until DeleteTaskDefinitions removes it. An already-deleted revision is fine; any
    other failure raises."""
    from botocore.exceptions import ClientError

    try:
        described = ecs.describe_task_definition(taskDefinition=task_definition)["taskDefinition"]
    except ClientError as exc:
        if "Unable to describe task definition" in exc.response["Error"].get("Message", ""):
            return
        raise
    arn = described["taskDefinitionArn"]
    if described["status"] == "DELETE_IN_PROGRESS":
        return
    if described["status"] == "ACTIVE":
        ecs.deregister_task_definition(taskDefinition=arn)
    failures = ecs.delete_task_definitions(taskDefinitions=[arn]).get("failures", [])
    if failures:
        raise RuntimeError(f"task definition {arn} teardown failed: {failures}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
