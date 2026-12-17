"""ecs-task-definition-cross-region-ecr-uri-rejected."""
from __future__ import annotations

import json
import time
from typing import Any

from behavioral_harness import tags

CHECK = "ecs-task-definition-cross-region-ecr-uri-rejected"
GROUP = "resource-binding"
SERVICES = ["cloudwatch", "ecr", "ecs"]

_EXEC_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """In a subnet reachable only through same-region ECR VPC endpoints, a task pulling a
    same-region image exits 0, while one naming another region's registry stops with
    TaskFailedToStart, a network configuration reason and no exit code."""
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ecs = ctx.client("ecs")
    ecr = ctx.client("ecr")
    _ensure_ecs_service_linked_role(ctx, iam)

    # A literal, not a region-pinned resource: the check's whole subject is "some other
    # real region" than ctx.region, and any second real region name would do here.
    other_region = "us-west-2" if ctx.region != "us-west-2" else "us-east-1"

    vpc_id, subnet_id, sg_id, route_table_id = _create_isolated_vpc(ctx, ec2)
    _create_gateway_endpoint(ctx, ec2, vpc_id, route_table_id, f"com.amazonaws.{ctx.region}.s3")
    _create_interface_endpoint(ctx, ec2, vpc_id, subnet_id, sg_id, f"com.amazonaws.{ctx.region}.ecr.api")
    _create_interface_endpoint(ctx, ec2, vpc_id, subnet_id, sg_id, f"com.amazonaws.{ctx.region}.ecr.dkr")

    cluster_arn = _create_cluster(ctx, ecs)
    prefix = ctx.unique_name("sim2real-ecrxr-")
    ecr.create_pull_through_cache_rule(ecrRepositoryPrefix=prefix, upstreamRegistryUrl="public.ecr.aws")
    ctx.on_cleanup(lambda: ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=prefix))

    account = ctx.client("sts").get_caller_identity()["Account"]
    repo_name = f"{prefix}/amazonlinux/amazonlinux"
    same_region_uri = f"{account}.dkr.ecr.{ctx.region}.amazonaws.com/{repo_name}:2023"
    cross_region_uri = f"{account}.dkr.ecr.{other_region}.amazonaws.com/{repo_name}:2023"

    # Trigger + wait for the pull-through cache to sync the tag from upstream using our own
    # credentials (normal internet path, not the isolated subnet), so the positive-control
    # RunTask pull below is a fast cache hit: a pull-through-cache repo only starts syncing on
    # an actual registry pull, and ECS's own pull-retry budget is too short to wait out that
    # first sync.
    _prewarm_pull_through_cache(ctx, ecr, repo_name, "2023")

    role_name = ctx.unique_name("sim2real-ecs-xregion-")
    iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_trust_doc("ecs-tasks.amazonaws.com"))
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_EXEC_POLICY_ARN)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_EXEC_POLICY_ARN))
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]

    # Positive control: same-region pull over the VPC endpoints, no internet at all.
    good_family = ctx.unique_name("sim2real-ecrxr-good-td-")
    good_task_def_arn = _register_task_def(ctx, ecs, family=good_family, image=same_region_uri, execution_role_arn=role_arn)
    good_task = _run_task_isolated(ctx, ecs, cluster_arn, good_task_def_arn, subnet_id, sg_id)
    good_final = _wait_task_status(ctx, ecs, cluster_arn, good_task["taskArn"], {"STOPPED"}, timeout_s=300.0)
    assert good_final["containers"][0].get("exitCode") == 0, f"same-region pull over VPC endpoints failed: {good_final}"
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))

    # Negative: cross-region registry hostname has no endpoint and no internet route.
    bad_family = ctx.unique_name("sim2real-ecrxr-bad-td-")
    bad_task_def_arn = _register_task_def(ctx, ecs, family=bad_family, image=cross_region_uri, execution_role_arn=role_arn)
    bad_task = _run_task_isolated(ctx, ecs, cluster_arn, bad_task_def_arn, subnet_id, sg_id)
    bad_final = _wait_task_status(ctx, ecs, cluster_arn, bad_task["taskArn"], {"STOPPED"}, timeout_s=600.0)

    assert bad_final.get("stopCode") == "TaskFailedToStart", f"unexpected stopCode: {bad_final.get('stopCode')}"
    reason = bad_final.get("stoppedReason", "")
    assert "network configuration" in reason.lower(), f"expected a network-reachability failure, got: {reason}"
    assert bad_final["containers"][0].get("exitCode") is None, f"container ran despite the unreachable registry: {bad_final}"


def _trust_doc(service_principal: str) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": service_principal}, "Action": "sts:AssumeRole"}
        ],
    }


def _ensure_ecs_service_linked_role(ctx, iam) -> None:
    """Proactively create (or confirm) AWSServiceRoleForECS so the very first RunTask in
    this account/region doesn't race the lazy service-linked-role creation, which surfaces
    as InvalidParameterException: Unable to assume the service linked role. Propagation
    after creation is bounded by _run_task_isolated's own retry loop below, not a sleep here."""
    from botocore.exceptions import ClientError

    try:
        iam.create_service_linked_role(AWSServiceName="ecs.amazonaws.com")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise


def _delete_with_retry(fn, retries: int = 72, sleep_s: float = 5.0) -> None:
    from botocore.exceptions import ClientError

    for i in range(retries):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("DependencyViolation",) and i < retries - 1:
                time.sleep(sleep_s)
                continue
            raise


def _create_isolated_vpc(ctx, ec2) -> tuple[str, str, str, str]:
    name = ctx.unique_name("sim2real-ecs-xregion-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.211.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.211.0.0/25",
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_subnet(SubnetId=subnet_id)))

    sg_id = ec2.create_security_group(
        VpcId=vpc_id,
        GroupName=name,
        Description="sim2real isolated subnet for cross-region ECR pull test",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_security_group(GroupId=sg_id)))

    # A freshly created security group has no ingress rules at all. The task's ENI and the
    # interface endpoints' ENIs share this same group, so without an explicit self-referencing
    # rule the task cannot reach the endpoints on 443 even though "it's the same SG" — SG
    # membership does not imply an implicit allow between members.
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "UserIdGroupPairs": [{"GroupId": sg_id}]}],
    )

    route_tables = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["RouteTables"]
    route_table_id = route_tables[0]["RouteTableId"]
    return vpc_id, subnet_id, sg_id, route_table_id


def _create_gateway_endpoint(ctx, ec2, vpc_id: str, route_table_id: str, service_name: str) -> str:
    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Gateway",
        VpcId=vpc_id,
        ServiceName=service_name,
        RouteTableIds=[route_table_id],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]))
    return endpoint_id


def _create_interface_endpoint(ctx, ec2, vpc_id: str, subnet_id: str, sg_id: str, service_name: str) -> str:
    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=vpc_id,
        ServiceName=service_name,
        SubnetIds=[subnet_id],
        SecurityGroupIds=[sg_id],
        PrivateDnsEnabled=True,
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]))
    _wait_endpoint_available(ec2, endpoint_id)
    return endpoint_id


def _wait_endpoint_available(ec2, endpoint_id: str, timeout_s: float = 300.0, interval_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        resp = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
        if resp and resp[0]["State"] == "available":
            return
        time.sleep(interval_s)
    raise AssertionError(f"VPC endpoint {endpoint_id} never became available within {timeout_s}s")


def _create_cluster(ctx, ecs) -> str:
    name = ctx.unique_name("sim2real-ecs-xregion-cluster-")
    arn = ecs.create_cluster(clusterName=name)["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: ecs.delete_cluster(cluster=arn))
    return arn


def _register_task_def(ctx, ecs, family: str, image: str, execution_role_arn: str) -> str:
    # Deliberately no logConfiguration: the isolated subnet has no CloudWatch Logs VPC
    # endpoint, and this check only needs task/container status, not log output.
    container = {
        "name": "app",
        "image": image,
        "essential": True,
        "command": ["/bin/sh", "-c", "exit 0"],
    }
    arn = ecs.register_task_definition(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu="256",
        memory="512",
        executionRoleArn=execution_role_arn,
        containerDefinitions=[container],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(lambda: _deregister_and_delete_task_def(ecs, arn))
    return arn


def _deregister_and_delete_task_def(ecs, arn: str) -> None:
    """Deregistering only makes a revision INACTIVE; DeleteTaskDefinitions removes it."""
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _run_task_isolated(
    ctx, ecs, cluster: str, task_def_arn: str, subnet_id: str, sg_id: str, retries: int = 15, retry_sleep_s: float = 8.0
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
                        "assignPublicIp": "DISABLED",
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
    assert last_exc is not None, "retry loop exited without ever calling run_task"
    raise last_exc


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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
