"""cli-ecs-deploy-fails-with-nonexistent-ecr-repository."""
from __future__ import annotations

import json
import subprocess
import time
import urllib.parse

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-ecs-deploy-fails-with-nonexistent-ecr-repository"
GROUP = "cli-pipeline"
SERVICES = ["cloudwatch", "ecr", "ecs"]


# The local docker daemon pulls the base image (busybox from ECR Public) itself; every
# ECR and ECS call goes to the target.
@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "dp:native", "plane:data")
def run(ctx) -> None:
    """RunTask with an image in a nonexistent ECR repository (RepositoryNotFoundException, exact
    message) is accepted but stops with TaskFailedToStart, a CannotPullContainerError reason and no
    exit code, while a task definition with a pushed image in the same cluster exits 0."""
    require_tools("aws", "docker")

    ecs = ctx.client("ecs")
    ecr = ctx.client("ecr")

    good_repo = _create_ecr_repo(ctx)
    # The registry host is the one the target published; ctx.endpoint_url keeps it on the target.
    registry = urllib.parse.urlsplit(ctx.endpoint_url(good_repo["uri"].split("/", 1)[0])).netloc
    _docker_login(ctx, registry)
    good_ref = _docker_pull_tag_push(ctx, good_repo["uri"], "v1")

    # A repository name we deliberately never create in this registry.
    bad_repo_name = ctx.unique_name("sim2real-ecr-missing-")
    bad_ref = f"{registry}/{bad_repo_name}:v1"
    account = ctx.client("sts").get_caller_identity()["Account"]
    missing = _error(lambda: ecr.describe_repositories(repositoryNames=[bad_repo_name]))
    assert missing["Code"] == "RepositoryNotFoundException", (
        f"expected RepositoryNotFoundException for a never-created repository, got {missing!r}"
    )
    expected_missing = (
        f"The repository with name '{bad_repo_name}' does not exist in the registry with id '{account}'"
    )
    assert missing["Message"] == expected_missing, f"unexpected refusal message: {missing['Message']!r}"

    cluster_arn = _create_ecs_cluster(ctx)
    role_arn = _create_ecs_execution_role(ctx)
    net = _check_network(ctx)
    net_cfg = {
        "awsvpcConfiguration": {
            "subnets": [net["subnet_id"]],
            "securityGroups": [net["sg_id"]],
            "assignPublicIp": "ENABLED",
        }
    }

    def _register(name_suffix, image_ref):
        family = ctx.unique_name(f"sim2real-{name_suffix}-taskdef-")
        td = ecs.register_task_definition(
            family=family,
            requiresCompatibilities=["FARGATE"],
            networkMode="awsvpc",
            cpu="256",
            memory="512",
            executionRoleArn=role_arn,
            containerDefinitions=[
                {"name": "app", "image": image_ref, "essential": True, "command": ["sh", "-c", "echo ok && exit 0"]}
            ],
            tags=[{"key": "sim2real", "value": "true"}],
        )["taskDefinition"]
        ctx.on_cleanup(lambda arn=td["taskDefinitionArn"]: _retire_task_definition(ecs, arn))
        return td

    good_td = _register("good", good_ref)
    bad_td = _register("bad", bad_ref)

    # Negative: task def references a nonexistent repository.
    bad_run = _run_task_with_role_retry(
        ctx, cluster=cluster_arn, taskDefinition=bad_td["taskDefinitionArn"], launchType="FARGATE",
        networkConfiguration=net_cfg, count=1,
    )
    assert bad_run["tasks"], f"run_task (bad image) unexpectedly rejected outright: {bad_run}"
    bad_task_arn = bad_run["tasks"][0]["taskArn"]
    bad_final = _poll_task_until_stopped(ctx, cluster_arn, bad_task_arn, timeout_s=180.0)
    assert bad_final["stopCode"] == "TaskFailedToStart", (
        f"expected the missing-repository task to fail to start, got stopCode={bad_final.get('stopCode')}"
    )
    assert "CannotPullContainerError" in bad_final.get("stoppedReason", ""), bad_final.get("stoppedReason")
    bad_containers = bad_final.get("containers", [])
    assert not bad_containers or bad_containers[0].get("exitCode") is None, (
        "container reported an exit code even though the image could never be pulled"
    )

    # Positive control: same cluster/role/network, valid repository -> runs to a clean exit.
    good_run = ecs.run_task(
        cluster=cluster_arn, taskDefinition=good_td["taskDefinitionArn"], launchType="FARGATE",
        networkConfiguration=net_cfg, count=1,
    )
    assert good_run["tasks"], f"run_task (good image) unexpectedly rejected: {good_run}"
    good_task_arn = good_run["tasks"][0]["taskArn"]
    good_final = _poll_task_until_stopped(ctx, cluster_arn, good_task_arn, timeout_s=180.0)
    assert good_final["stopCode"] == "EssentialContainerExited", (
        f"expected the positive-control task to exit cleanly, got stopCode={good_final.get('stopCode')!r}"
    )
    assert good_final["containers"][0]["exitCode"] == 0, (
        f"expected the positive-control container to exit 0, got {good_final['containers'][0].get('exitCode')!r}"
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
        repositoryName=name,
        imageScanningConfiguration={"scanOnPush": scan_on_push},
        tags=[{"Key": "sim2real", "Value": "true"}],
    )["repository"]
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=name, force=True))
    return {"name": name, "uri": resp["repositoryUri"], "arn": resp["repositoryArn"]}


def _create_ecs_cluster(ctx) -> str:
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-cluster-")
    arn = ecs.create_cluster(
        clusterName=name, tags=[{"key": "sim2real", "value": "true"}]
    )["cluster"]["clusterArn"]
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
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]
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


def _run_task_with_role_retry(ctx, *, timeout_s: float = 60.0, **kwargs) -> dict:
    """ecs.run_task can fail with ClientException("...unable to assume the role...") for a
    short window right after the execution role's trust policy / attached policy is created,
    before IAM propagation completes. Retry until it succeeds or the deadline passes."""
    ecs = ctx.client("ecs")
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            return ecs.run_task(**kwargs)
        except Exception as exc:  # noqa: BLE001
            msg = str(exc)
            if "assume the role" in msg or "AccessDenied" in msg:
                last_err = exc
                time.sleep(5)
                continue
            raise
    raise AssertionError(f"run_task never succeeded within {timeout_s}s (IAM propagation?): {last_err}")


def _poll_task_until_stopped(ctx, cluster_arn: str, task_arn: str, timeout_s: float = 240.0) -> dict:
    ecs = ctx.client("ecs")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        desc = ecs.describe_tasks(cluster=cluster_arn, tasks=[task_arn])["tasks"]
        if desc:
            last = desc[0]
            if last["lastStatus"] == "STOPPED":
                return last
        time.sleep(5)
    raise AssertionError(f"task never reached STOPPED within {timeout_s}s, last={last}")


def _error(fn) -> dict:
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]
    raise AssertionError(f"expected a ClientError, but the call SUCCEEDED and returned {result!r}")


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
