"""cli-ecs-update-service-new-image-triggers-deployment."""
from __future__ import annotations

import json
import subprocess
import time
import urllib.parse

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-ecs-update-service-new-image-triggers-deployment"
GROUP = "cli-pipeline"
SERVICES = ["cloudwatch", "ecr", "ecs"]


# The local docker daemon pulls the base image (busybox from ECR Public) itself; every
# ECR and ECS call goes to the target.
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """aws CLI update-service with a new task-definition revision (new ECR image tag) rolls
    out a new PRIMARY deployment; SDK DescribeServices confirms the running task actually
    switched to the new task-definition ARN, not just that the API call returned 200."""
    require_tools("aws", "docker")

    ecs = ctx.client("ecs")
    repo = _create_ecr_repo(ctx)
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(repo["uri"].split("/", 1)[0])).netloc
    _docker_login(ctx, registry)
    ref_v1 = _docker_pull_tag_push(ctx, repo["uri"], "v1")
    ref_v2 = _docker_pull_tag_push(ctx, repo["uri"], "v2")

    cluster_arn = _create_ecs_cluster(ctx)
    role_arn = _create_ecs_execution_role(ctx)
    net = _check_network(ctx)
    family = ctx.unique_name("sim2real-svc-taskdef-")

    def _register(image_ref):
        td = ecs.register_task_definition(
            family=family,
            requiresCompatibilities=["FARGATE"],
            networkMode="awsvpc",
            cpu="256",
            memory="512",
            executionRoleArn=role_arn,
            containerDefinitions=[
                {
                    "name": "app",
                    "image": image_ref,
                    "essential": True,
                    "command": ["sh", "-c", "while true; do sleep 5; done"],
                }
            ],
        )["taskDefinition"]
        ctx.on_cleanup(lambda arn=td["taskDefinitionArn"]: _retire_task_definition(ecs, arn))
        return td

    td_v1 = _register(ref_v1)
    net_cfg = {
        "awsvpcConfiguration": {
            "subnets": [net["subnet_id"]],
            "securityGroups": [net["sg_id"]],
            "assignPublicIp": "ENABLED",
        }
    }

    service_name = ctx.unique_name("sim2real-svc-")
    svc_out = _run_aws_with_role_retry(
        ctx,
        "ecs",
        "create-service",
        "--cluster",
        cluster_arn,
        "--service-name",
        service_name,
        "--task-definition",
        td_v1["taskDefinitionArn"],
        "--desired-count",
        "1",
        "--launch-type",
        "FARGATE",
        "--network-configuration",
        json.dumps(net_cfg),
    )
    service_arn = svc_out["service"]["serviceArn"]
    ctx.on_cleanup(lambda: ecs.delete_service(cluster=cluster_arn, service=service_arn, force=True))

    steady = _poll_service_steady(ctx, cluster_arn, service_arn, expected_task_def=td_v1["taskDefinitionArn"], timeout_s=240.0)
    assert steady["runningCount"] == 1, f"expected 1 running task on initial deploy, got {steady['runningCount']}"
    assert steady["deployments"][0]["taskDefinition"] == td_v1["taskDefinitionArn"], (
        f"expected initial deployment on {td_v1['taskDefinitionArn']}, got {steady['deployments'][0]['taskDefinition']}"
    )

    td_v2 = _register(ref_v2)
    _run_aws(
        ctx,
        "ecs",
        "update-service",
        "--cluster",
        cluster_arn,
        "--service",
        service_arn,
        "--task-definition",
        td_v2["taskDefinitionArn"],
        timeout_s=60.0,
    )

    steady2 = _poll_service_steady(ctx, cluster_arn, service_arn, expected_task_def=td_v2["taskDefinitionArn"], timeout_s=240.0)
    assert len(steady2["deployments"]) == 1, f"expected rollout to converge to a single deployment, got {steady2['deployments']}"
    assert steady2["deployments"][0]["taskDefinition"] == td_v2["taskDefinitionArn"], (
        f"expected converged deployment on {td_v2['taskDefinitionArn']}, got {steady2['deployments'][0]['taskDefinition']}"
    )
    assert steady2["runningCount"] == 1, f"expected 1 running task after rollout to v2, got {steady2['runningCount']}"

    running_tasks = ecs.list_tasks(cluster=cluster_arn, serviceName=service_name, desiredStatus="RUNNING")["taskArns"]
    assert running_tasks, "no running tasks after rollout to v2"
    detail = ecs.describe_tasks(cluster=cluster_arn, tasks=running_tasks)["tasks"][0]
    assert detail["taskDefinitionArn"] == td_v2["taskDefinitionArn"], "running task did not actually switch to the new image's task definition"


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


def _run_aws(ctx, *args: str, timeout_s=30.0, check=True):
    proc = _run_shell(
        ctx, ["aws", "--output", "json", *args], env_extra={"AWS_PAGER": ""}, timeout_s=timeout_s, check=check
    )
    if not proc.stdout.strip():
        return {}
    try:
        return json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        return proc.stdout.strip()


def _docker_login(ctx, registry: str) -> None:
    cmd = f"aws ecr get-login-password --region {ctx.region} | docker login --username AWS --password-stdin {registry}"
    _run_shell(ctx, cmd, timeout_s=30.0)


def _docker_pull_tag_push(ctx, repo_uri: str, tag: str, source_image="public.ecr.aws/docker/library/busybox:latest") -> str:
    host, path = repo_uri.split("/", 1)
    dest = f"{urllib.parse.urlsplit(ctx.endpoint_url(host)).netloc}/{path}:{tag}"
    _run_shell(ctx, ["docker", "pull", source_image], timeout_s=180.0)
    _run_shell(ctx, ["docker", "tag", source_image, dest], timeout_s=30.0)
    _run_shell(ctx, ["docker", "push", dest], timeout_s=180.0)
    return dest


def _create_ecr_repo(ctx, scan_on_push: bool = False) -> dict:
    ecr = ctx.client("ecr")
    name = ctx.unique_name("sim2real-ecr-")
    resp = ecr.create_repository(
        repositoryName=name, imageScanningConfiguration={"scanOnPush": scan_on_push}
    )["repository"]
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return {"name": name, "uri": resp["repositoryUri"], "arn": resp["repositoryArn"]}


def _create_ecs_cluster(ctx) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-cluster-")
    arn = ecs.create_cluster(clusterName=name)["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=arn))
    return arn


def _create_ecs_execution_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-ecsexec-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "ecs-tasks.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn))
    for _ in range(15):
        try:
            iam.get_role(RoleName=role_name)
            break
        except Exception:
            time.sleep(2)
    return role_arn


def _check_network(ctx):
    net = _create_network(ctx, n_subnets=1)
    return net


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


def _run_aws_with_role_retry(ctx, *args: str, timeout_s: float = 60.0, retry_budget_s: float = 60.0) -> dict:
    """CLI calls that assume an ECS execution/task role right after it was created can fail
    with ClientException("...unable to assume the role...") for a short window before IAM
    propagation completes. Retry until it succeeds."""
    deadline = time.monotonic() + retry_budget_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            return _run_aws(ctx, *args, timeout_s=timeout_s)
        except AssertionError as exc:
            msg = str(exc)
            if "assume the role" in msg or "AccessDenied" in msg:
                last_exc = exc
                time.sleep(5)
                continue
            raise
    raise AssertionError(f"CLI call never succeeded within {retry_budget_s}s (IAM propagation?): {last_exc}")


def _poll_service_steady(ctx, cluster_arn: str, service_arn: str, *, expected_task_def: str, timeout_s: float = 240.0) -> dict:
    ecs = ctx.client("ecs")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        desc = ecs.describe_services(cluster=cluster_arn, services=[service_arn])["services"]
        if desc:
            last = desc[0]
            deployments = last.get("deployments", [])
            if (
                len(deployments) == 1
                and deployments[0]["taskDefinition"] == expected_task_def
                and deployments[0]["rolloutState"] == "COMPLETED"
                and last["runningCount"] == last["desiredCount"]
            ):
                return last
        time.sleep(2)
    raise AssertionError(f"service never reached steady state on {expected_task_def} within {timeout_s}s, last={last}")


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
