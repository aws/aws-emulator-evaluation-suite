"""ecs-execution-role-missing-ecr-pull-permission-blocks-task."""
from __future__ import annotations

import json
import time
from typing import Any

from behavioral_harness import tags

CHECK = "ecs-execution-role-missing-ecr-pull-permission-blocks-task"
GROUP = "permission-boundary"
SERVICES = ["cloudwatch", "ecr", "ecs"]

_SIM2REAL_TAGS = [{"key": "sim2real:managed", "value": "true"}]
_SIM2REAL_IAM_TAGS = [{"Key": "sim2real:managed", "Value": "true"}]
_SIM2REAL_LOGS_TAGS = {"sim2real:managed": "true"}

_EXEC_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
_LOGS_ONLY_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": "*",
            }
        ],
    }
)


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A task whose execution role lacks the ECR pull permissions stops with TaskFailedToStart, a
    ResourceInitializationError access-denied reason and no exit code, while the same task
    definition with a permitted role runs and exits 0."""
    iam = ctx.client("iam")
    ecs = ctx.client("ecs")
    ecr = ctx.client("ecr")
    _ensure_ecs_service_linked_role(ctx, iam)

    subnet_id, sg_id = _check_subnet_and_sg(ctx)

    cluster_arn = _create_cluster(ctx, ecs)
    log_group = _create_log_group(ctx)
    prefix = ctx.unique_name("sim2real-ecrpull-")
    ecr.create_pull_through_cache_rule(ecrRepositoryPrefix=prefix, upstreamRegistryUrl="public.ecr.aws")
    ctx.on_cleanup(lambda: ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=prefix))

    account = ctx.client("sts").get_caller_identity()["Account"]
    repo_name = f"{prefix}/amazonlinux/amazonlinux"
    tag = "2023"
    image_uri = f"{account}.dkr.ecr.{ctx.region}.amazonaws.com/{repo_name}:{tag}"

    # Trigger + wait for the pull-through cache to sync from upstream using our own
    # credentials, so the later RunTask pulls are fast cache hits: this isolates the
    # execution role's missing ECR permission as the sole broken factor for the bad task,
    # and keeps the good task's pull well inside ECS's own pull-retry budget.
    _prewarm_pull_through_cache(ctx, ecr, repo_name, tag)
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))

    # Role with correct trust, but NO ECR permissions at all -> isolates the ECR pull
    # permission as the sole broken factor.
    no_ecr_role_name = ctx.unique_name("sim2real-ecs-noecr-")
    iam.create_role(
        RoleName=no_ecr_role_name,
        AssumeRolePolicyDocument=json.dumps(_trust_doc("ecs-tasks.amazonaws.com")),
        Tags=_SIM2REAL_IAM_TAGS,
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=no_ecr_role_name))
    iam.put_role_policy(RoleName=no_ecr_role_name, PolicyName="logs-only", PolicyDocument=_LOGS_ONLY_POLICY)
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=no_ecr_role_name, PolicyName="logs-only"))
    no_ecr_role_arn = iam.get_role(RoleName=no_ecr_role_name)["Role"]["Arn"]

    bad_family = ctx.unique_name("sim2real-ecrpull-bad-td-")
    bad_task_def_arn = _register_task_def(
        ctx,
        ecs,
        family=bad_family,
        image=image_uri,
        execution_role_arn=no_ecr_role_arn,
        log_group=log_group,
        stream_prefix="ecs-bad",
    )
    bad_task = _run_task_with_retry(ctx, ecs, cluster_arn, bad_task_def_arn, subnet_id, sg_id)
    bad_final = _wait_task_status(ctx, ecs, cluster_arn, bad_task["taskArn"], {"STOPPED"}, timeout_s=180.0)

    assert bad_final.get("stopCode") == "TaskFailedToStart", f"unexpected stopCode: {bad_final.get('stopCode')}"
    reason = bad_final.get("stoppedReason", "")
    # A role with NO ecr:* grants at all is denied ecr:GetAuthorizationToken, which Fargate
    # checks during its own resource-initialization phase -- before it ever attempts the
    # registry pull that CannotPullContainerError would name.
    assert "ResourceInitializationError" in reason, f"expected a resource-init failure, got: {reason}"
    assert "accessdenied" in reason.lower() or "not authorized" in reason.lower(), (
        f"expected an access-denial reason, got: {reason}"
    )
    # Effect absent: the container never actually started running.
    assert bad_final["containers"][0].get("exitCode") is None, f"container ran despite missing permission: {bad_final}"

    # Positive control: same image, a role WITH the ECR pull permissions -> succeeds.
    good_role_name = ctx.unique_name("sim2real-ecs-withecr-")
    iam.create_role(
        RoleName=good_role_name,
        AssumeRolePolicyDocument=json.dumps(_trust_doc("ecs-tasks.amazonaws.com")),
        Tags=_SIM2REAL_IAM_TAGS,
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=good_role_name))
    iam.attach_role_policy(RoleName=good_role_name, PolicyArn=_EXEC_POLICY_ARN)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=good_role_name, PolicyArn=_EXEC_POLICY_ARN))
    good_role_arn = iam.get_role(RoleName=good_role_name)["Role"]["Arn"]

    good_family = ctx.unique_name("sim2real-ecrpull-good-td-")
    good_task_def_arn = _register_task_def(
        ctx,
        ecs,
        family=good_family,
        image=image_uri,
        execution_role_arn=good_role_arn,
        log_group=log_group,
        stream_prefix="ecs-good",
    )
    good_task = _run_task_with_retry(ctx, ecs, cluster_arn, good_task_def_arn, subnet_id, sg_id)
    good_final = _wait_task_status(ctx, ecs, cluster_arn, good_task["taskArn"], {"STOPPED"}, timeout_s=180.0)
    assert good_final["containers"][0].get("exitCode") == 0, f"positive control failed to run: {good_final}"

    repos = ecr.describe_repositories(repositoryNames=[repo_name])["repositories"]
    assert repos, "pull-through cache never populated the private ECR repository"


def _ensure_ecs_service_linked_role(ctx, iam) -> None:
    """Proactively create (or confirm) AWSServiceRoleForECS so the very first RunTask in
    this account/region doesn't race the lazy service-linked-role creation, which surfaces
    as InvalidParameterException: Unable to assume the service linked role."""
    from botocore.exceptions import ClientError

    try:
        iam.create_service_linked_role(AWSServiceName="ecs.amazonaws.com")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise

    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        try:
            iam.get_role(RoleName="AWSServiceRoleForECS")
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
            time.sleep(2.0)
    raise AssertionError("AWSServiceRoleForECS did not become visible within 30s of creation")


def _trust_doc(service_principal: str) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service_principal}, "Action": "sts:AssumeRole"}
        ],
    }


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


def _create_cluster(ctx, ecs) -> str:
    name = ctx.unique_name("sim2real-ecs-cluster-")
    arn = ecs.create_cluster(clusterName=name, tags=_SIM2REAL_TAGS)["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=arn))
    return arn


def _create_log_group(ctx) -> str:
    logs = ctx.client("logs")
    name = ctx.unique_name("/sim2real/ecs/")
    logs.create_log_group(logGroupName=name, tags=_SIM2REAL_LOGS_TAGS)
    ctx.on_cleanup(lambda: logs.delete_log_group(logGroupName=name))
    return name


def _register_task_def(
    ctx,
    ecs,
    family: str,
    image: str,
    execution_role_arn: str,
    log_group: str,
    stream_prefix: str,
) -> str:
    container = {
        "name": "app",
        "image": image,
        "essential": True,
        "command": ["/bin/sh", "-c", "echo pulled-ok && exit 0"],
        "logConfiguration": {
            "logDriver": "awslogs",
            "options": {
                "awslogs-group": log_group,
                "awslogs-region": ctx.region,
                "awslogs-stream-prefix": stream_prefix,
            },
        },
    }
    arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        executionRoleArn=execution_role_arn,
        containerDefinitions=[container],
        tags=_SIM2REAL_TAGS,
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _retire_task_definition(ecs, arn))
    return arn


def _run_task_with_retry(
    ctx,
    ecs,
    cluster: str,
    task_def_arn: str,
    subnet_id: str,
    sg_id: str,
    retries: int = 15,
    retry_sleep_s: float = 8.0,
) -> dict[str, Any]:
    from botocore.exceptions import ClientError

    last_exc: Exception | None = None
    for _ in range(retries):
        try:
            resp = ecs.run_task(
                cluster=cluster,
                taskDefinition=task_def_arn,
                launchType="FARGATE",
                count=1,
                networkConfiguration={
                    "awsvpcConfiguration": {
                        "subnets": [subnet_id],
                        "securityGroups": [sg_id],
                        "assignPublicIp": "ENABLED",
                    }
                },
            )
            if resp.get("failures"):
                raise AssertionError(f"RunTask returned failures: {resp['failures']}")
            return resp["tasks"][0]
        except ClientError as exc:
            last_exc = exc
            code = exc.response["Error"]["Code"]
            msg = str(exc).lower()
            if code in ("ClientException", "InvalidParameterException") and (
                "assume" in msg or "service linked role" in msg or "service-linked role" in msg
            ):
                time.sleep(retry_sleep_s)
                continue
            raise
    assert last_exc is not None, "retry loop exited without recording the exception that triggered it"
    raise last_exc


def _wait_task_status(
    ctx, ecs, cluster: str, task_arn: str, target_statuses: set[str], timeout_s: float = 240.0, interval_s: float = 5.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    last: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        resp = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])
        tasks = resp.get("tasks", [])
        if tasks:
            last = tasks[0]
            if last["lastStatus"] in target_statuses:
                return last
        time.sleep(interval_s)
    raise AssertionError(f"task {task_arn} did not reach {target_statuses} within {timeout_s}s (last={last})")


def _prewarm_pull_through_cache(
    ctx, ecr, repo_name: str, tag: str, timeout_s: float = 150.0, interval_s: float = 5.0
) -> None:
    """A pull-through-cache repository only starts syncing from its upstream on an actual
    registry pull (the Docker Registry HTTP API v2), and ECS/Fargate's own pull-retry budget
    is too short to wait out that first sync. Trigger + wait for the sync directly against
    the ECR registry using our own credentials, so the later ECS RunTask pull is a fast
    cache hit."""
    import urllib.error
    import urllib.request

    auth = ecr.get_authorization_token()["authorizationData"][0]
    auth_token = auth["authorizationToken"]
    url = f"{ctx.endpoint_url(auth['proxyEndpoint']).rstrip('/')}/v2/{repo_name}/manifests/{tag}"
    accept = ", ".join(
        [
            "application/vnd.docker.distribution.manifest.v2+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.oci.image.index.v1+json",
        ]
    )
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    server_errors = 0
    while time.monotonic() < deadline:
        req = urllib.request.Request(url, headers={"Authorization": f"Basic {auth_token}", "Accept": accept})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    return
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code >= 500:
                server_errors += 1
                if server_errors >= 10:
                    raise AssertionError(
                        f"registry answered {exc.code} to {server_errors} manifest pulls of "
                        f"{repo_name}:{tag}"
                    ) from exc
            if exc.code in (404, 429, 500, 502, 503):
                time.sleep(interval_s)
                continue
            raise
        except urllib.error.URLError as exc:
            last_err = exc
            time.sleep(interval_s)
            continue
        time.sleep(interval_s)
    raise AssertionError(f"pull-through cache for {repo_name}:{tag} never synced within {timeout_s}s ({last_err})")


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
