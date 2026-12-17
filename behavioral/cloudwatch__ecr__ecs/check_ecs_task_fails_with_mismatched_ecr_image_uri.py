"""ecs-task-fails-with-mismatched-ecr-image-uri."""
from __future__ import annotations

import json
import time
from typing import Any

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "ecs-task-fails-with-mismatched-ecr-image-uri"
GROUP = "resource-binding"
SERVICES = ["cloudwatch", "ecr", "ecs"]

_EXEC_POLICY_ARN = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:api", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A task definition naming a tag absent from a reachable private ECR repository stops with
    CannotPullContainerError and its container never runs, while the same repository and role
    with an existing tag pull and run."""
    iam = ctx.client("iam")
    ecs = ctx.client("ecs")
    ecr = ctx.client("ecr")
    _ensure_ecs_service_linked_role(ctx, iam)

    try:
        subnet_id, sg_id = _default_subnet_and_sg(ctx)
    except _NoDefaultVpc as exc:
        raise AssertionError(str(exc)) from exc

    cluster_arn = _create_cluster(ctx, ecs)
    log_group = _create_log_group(ctx)
    prefix = ctx.unique_name("sim2real-ecrtag-")
    ecr.create_pull_through_cache_rule(ecrRepositoryPrefix=prefix, upstreamRegistryUrl="public.ecr.aws")
    ctx.on_cleanup(lambda: ecr.delete_pull_through_cache_rule(ecrRepositoryPrefix=prefix))

    account = ctx.client("sts").get_caller_identity()["Account"]
    repo_name = f"{prefix}/amazonlinux/amazonlinux"
    valid_uri = f"{account}.dkr.ecr.{ctx.region}.amazonaws.com/{repo_name}:2023"
    bogus_uri = f"{account}.dkr.ecr.{ctx.region}.amazonaws.com/{repo_name}:sim2real-nonexistent-tag-9f3a2"

    role_name = ctx.unique_name("sim2real-ecs-ecrtag-")
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_trust_doc("ecs-tasks.amazonaws.com")),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_EXEC_POLICY_ARN)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_EXEC_POLICY_ARN))
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]

    # Trigger + wait for the pull-through cache to sync the VALID tag from upstream using
    # our own credentials, so the positive-control RunTask pull below is a fast cache hit
    # (a pull-through-cache repo only starts syncing on an actual registry pull, and ECS's
    # own pull-retry budget is too short to wait out that first sync). We deliberately never
    # do this for the bogus tag: that tag must never resolve, cached or not.
    _prewarm_pull_through_cache(ctx, ecr, repo_name, "2023")

    # Positive control first: prove this repository/role/network path genuinely works.
    good_family = ctx.unique_name("sim2real-ecrtag-good-td-")
    good_task_def_arn = _register_task_def(
        ctx, ecs, family=good_family, image=valid_uri, execution_role_arn=role_arn, log_group=log_group, stream_prefix="ecs-good"
    )
    good_task = _run_task_with_retry(ctx, ecs, cluster_arn, good_task_def_arn, subnet_id, sg_id)
    good_final = _wait_task_status(ctx, ecs, cluster_arn, good_task["taskArn"], {"STOPPED"}, timeout_s=180.0)
    assert good_final["containers"][0].get("exitCode") == 0, f"positive control failed: {good_final}"
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo_name, force=True))

    # Negative: same repository, a tag that was never pushed/cached.
    bad_family = ctx.unique_name("sim2real-ecrtag-bad-td-")
    bad_task_def_arn = _register_task_def(
        ctx, ecs, family=bad_family, image=bogus_uri, execution_role_arn=role_arn, log_group=log_group, stream_prefix="ecs-bad"
    )
    bad_task = _run_task_with_retry(ctx, ecs, cluster_arn, bad_task_def_arn, subnet_id, sg_id)
    bad_final = _wait_task_status(ctx, ecs, cluster_arn, bad_task["taskArn"], {"STOPPED"}, timeout_s=180.0)

    assert bad_final.get("stopCode") == "TaskFailedToStart", f"unexpected stopCode: {bad_final.get('stopCode')}"
    reason = bad_final.get("stoppedReason", "")
    assert "CannotPullContainerError" in reason, f"expected a pull failure, got: {reason}"
    assert "manifest" in reason.lower(), f"expected a manifest/tag-not-found reason, got: {reason}"
    assert bad_final["containers"][0].get("exitCode") is None, f"container ran despite the bogus tag: {bad_final}"

    images = ecr.describe_images(repositoryName=repo_name)["imageDetails"]
    all_tags = {t for img in images for t in (img.get("imageTags") or [])}
    assert "sim2real-nonexistent-tag-9f3a2" not in all_tags, "the bogus tag should never have materialized in the repo"


# ===== helpers =====
class _NoDefaultVpc(Exception):
    pass


def _ensure_ecs_service_linked_role(ctx, iam) -> None:
    """Proactively create (or confirm) AWSServiceRoleForECS so the very first RunTask in
    this account/region doesn't race the lazy service-linked-role creation, which surfaces
    as InvalidParameterException: Unable to assume the service linked role. Bound the wait
    for the role to actually become visible instead of sleeping a fixed amount; the
    downstream _run_task_with_retry also retries on this exact race as a second line of
    defense."""
    from botocore.exceptions import ClientError

    try:
        iam.create_service_linked_role(AWSServiceName="ecs.amazonaws.com")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInput":
            raise
        return  # already exists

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


def _default_subnet_and_sg(ctx) -> tuple[str, str]:
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise _NoDefaultVpc("no shared network VPC in this account/region to launch a Fargate task into")
    vpc_id = vpcs[0]["VpcId"]
    subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"]
    if not subnets:
        raise _NoDefaultVpc("shared network has no subnets to launch a Fargate task into")
    subnet_id = subnets[0]["SubnetId"]
    sgs = ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "group-name", "Values": ["default"]}]
    )["SecurityGroups"]
    sg_id = sgs[0]["GroupId"]
    return subnet_id, sg_id


def _create_cluster(ctx, ecs) -> str:
    name = ctx.unique_name("sim2real-ecs-cluster-")
    arn = ecs.create_cluster(
        clusterName=name, tags=[{"key": "sim2real-check", "value": CHECK}]
    )["cluster"]["clusterArn"]
    ctx.on_cleanup(lambda: _drain_and_delete_ecs_cluster(ecs, arn))
    return arn


def _create_log_group(ctx) -> str:
    logs = ctx.client("logs")
    name = ctx.unique_name("/sim2real/ecs/")
    logs.create_log_group(logGroupName=name, tags={"sim2real-check": CHECK})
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
        "command": ["/bin/sh", "-c", "exit 0"],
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
    assert last_exc is not None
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



def _drain_and_delete_ecs_cluster(ecs, cluster, timeout_s=900.0, interval_s=10.0):
    """Stop a cluster's services and tasks, wait until the tasks have stopped, then delete it.

    DeleteCluster is refused while services, tasks or container instances remain, and a task's
    ENI stays in the shared network until the task has stopped, which keeps the network from
    being deleted.
    """
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s

    def arns(op, key, **kw):
        return [a for page in ecs.get_paginator(op).paginate(cluster=cluster, **kw) for a in page.get(key, [])]

    try:
        services = arns("list_services", "serviceArns")
    except ClientError as e:
        if e.response["Error"]["Code"] == "ClusterNotFoundException":
            return
        raise
    for service in services:
        for call in (
            lambda s=service: ecs.update_service(cluster=cluster, service=s, desiredCount=0),
            lambda s=service: ecs.delete_service(cluster=cluster, service=s, force=True),
        ):
            try:
                call()
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in (
                    "ServiceNotFoundException", "ServiceNotActiveException", "ClusterNotFoundException",
                ):
                    raise
    while True:
        for task in arns("list_tasks", "taskArns", desiredStatus="RUNNING"):
            try:
                ecs.stop_task(cluster=cluster, task=task, reason="sim2real teardown")
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                    raise
        stopping = arns("list_tasks", "taskArns", desiredStatus="STOPPED")
        live = []
        for i in range(0, len(stopping), 100):
            live += [t for t in ecs.describe_tasks(cluster=cluster, tasks=stopping[i:i + 100])["tasks"]
                     if t.get("lastStatus") != "STOPPED"]
        if not live and not arns("list_tasks", "taskArns", desiredStatus="RUNNING"):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f"{len(live)} task(s) in {cluster} still not STOPPED after {timeout_s:.0f}s")
        time.sleep(interval_s)
    while True:
        try:
            ecs.delete_cluster(cluster=cluster)
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "ClusterNotFoundException":
                return
            if code == "ClusterContainsContainerInstancesException":
                for instance in arns("list_container_instances", "containerInstanceArns"):
                    try:
                        ecs.deregister_container_instance(cluster=cluster, containerInstance=instance, force=True)
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "ClusterNotFoundException":
                            raise
            elif code not in (
                "ClusterContainsTasksException",
                "ClusterContainsServicesException",
                "UpdateInProgressException",
                "ResourceInUseException",
            ):
                raise
            if time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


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
