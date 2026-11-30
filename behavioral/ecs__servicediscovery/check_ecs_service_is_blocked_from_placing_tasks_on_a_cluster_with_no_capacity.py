"""ecs-service-is-blocked-from-placing-tasks-on-a-cluster-with-no-capacity."""

from __future__ import annotations

import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-service-is-blocked-from-placing-tasks-on-a-cluster-with-no-capacity"
GROUP = "service-registries-rejection"
SERVICES = ['ecs', 'servicediscovery']


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _cluster(ctx) -> str:
    """An empty ECS cluster, with its delete registered immediately.

    The delete retries: a cluster still holding an ACTIVE service raises
    ClusterContainsServicesException until the service delete has drained.
    """
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-behav-ecs-cl-")
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))
    return name


def _delete_cluster(ctx, name: str) -> None:
    ecs = ctx.client("ecs")
    _drain_and_delete_ecs_cluster(ecs, name)


def _namespace(ctx) -> tuple[str, str]:
    """A private-DNS Cloud Map namespace, waited to SUCCESS. Returns (id, name).

    CreatePrivateDnsNamespace is asynchronous: the namespace exists only once GetOperation
    reports SUCCESS, typically 36-40 s on AWS.
    """
    sd = ctx.client("servicediscovery")
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(
        Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert vpcs, "the account has no shared network VPC -- a prerequisite every account guarantees"
    vpc = vpcs[0]["VpcId"]
    name = ctx.unique_name("sim2real-behav-ns-") + ".local"
    op = sd.create_private_dns_namespace(Name=name, Vpc=vpc,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["OperationId"]
    operation = _poll(
        lambda: sd.get_operation(OperationId=op)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        timeout_s=300.0, interval_s=5.0,
        description=f"CreatePrivateDnsNamespace operation {op} reached a terminal state",
    )
    assert operation["Status"] == "SUCCESS", (
        f"the namespace operation ended {operation['Status']!r}: "
        f"{operation.get('ErrorCode')!r} {operation.get('ErrorMessage')!r}"
    )
    ns_id = operation["Targets"]["NAMESPACE"]
    ctx.on_cleanup(lambda: _delete_namespace(ctx, ns_id))
    return ns_id, name


def _delete_namespace(ctx, ns_id: str) -> None:
    """Retries: ResourceInUse until every Cloud Map service inside it is gone."""
    sd = ctx.client("servicediscovery")
    for _ in range(18):
        try:
            sd.delete_namespace(Id=ns_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NamespaceNotFound":
                return
            time.sleep(8)
    raise RuntimeError(f"could not delete Cloud Map namespace {ns_id}")


def _sd_service(ctx, ns_id: str, record_type: str = "SRV", custom_health: bool = True) -> dict:
    """A Cloud Map service in the namespace, with its delete registered immediately."""
    sd = ctx.client("servicediscovery")
    kwargs = {
        "Name": ctx.unique_name("sim2real-behav-sd-"),
        "NamespaceId": ns_id,
        "DnsConfig": {"DnsRecords": [{"Type": record_type, "TTL": 60}]},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    if custom_health:
        kwargs["HealthCheckCustomConfig"] = {"FailureThreshold": 1}
    service = sd.create_service(**kwargs)["Service"]
    ctx.on_cleanup(lambda: _delete_sd_service(ctx, service["Id"]))
    return service


def _delete_sd_service(ctx, service_id: str) -> None:
    """Deregister every instance first: DeleteService raises ResourceInUse while any remain.

    Retries, because ECS deregisters auto-registered instances asynchronously (~45 s).
    """
    sd = ctx.client("servicediscovery")
    for _ in range(18):
        try:
            for inst in sd.list_instances(ServiceId=service_id).get("Instances") or []:
                try:
                    sd.deregister_instance(ServiceId=service_id, InstanceId=inst["Id"])
                except ClientError as err:
                    if err.response["Error"]["Code"] not in ("InstanceNotFound", "ServiceNotFound"):
                        raise
            sd.delete_service(Id=service_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServiceNotFound":
                return
            time.sleep(8)
    raise RuntimeError(f"could not delete Cloud Map service {service_id}")


def _task_definition(ctx, memory: int = 128) -> tuple[str, str]:
    """A bridge/EC2 task definition running nginx from the public ECR mirror; (family, container).

    hostPort 0 asks ECS for an ephemeral host port, so the SRV record carries a port ECS chose.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-td-")
    container = "sim2real-app"
    ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": container,
            "image": "public.ecr.aws/docker/library/nginx:1.30",
            "essential": True, "cpu": 128, "memory": memory,
            "portMappings": [{"containerPort": 80, "hostPort": 0, "protocol": "tcp"}],
        }],
    )
    ctx.on_cleanup(lambda: _drop_task_definitions(ctx, family))
    return family, container


def _drop_task_definitions(ctx, family: str) -> None:
    ecs = ctx.client("ecs")
    try:
        for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family):
            for arn in page["taskDefinitionArns"]:
                ecs.deregister_task_definition(taskDefinition=arn)
                ecs.delete_task_definitions(taskDefinitions=[arn])
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"could not drop task definitions for {family}: {exc}") from exc


def _drop_service(ctx, cluster: str, service: str) -> None:
    ecs = ctx.client("ecs")
    try:
        ecs.update_service(cluster=cluster, service=service, desiredCount=0)
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                 "ServiceNotActiveException",
                                                 "ClusterNotFoundException"):
            raise RuntimeError(f"could not delete ECS service {service}: {exc}") from exc


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """An ACTIVE service asking for one task on a cluster with no container instance never places
    it, reports a scheduler event, and registers nothing in Cloud Map: ECS registers an instance
    only once a task actually runs, not when CreateService names a registry.
    """
    ecs = ctx.client("ecs")
    sd = ctx.client("servicediscovery")
    cluster = _cluster(ctx)
    assert ecs.list_container_instances(cluster=cluster)["containerInstanceArns"] == [], (
        "the cluster under test already has capacity, so nothing below is a placement refusal"
    )
    ns_id, ns_name = _namespace(ctx)
    registry = _sd_service(ctx, ns_id)
    family, container = _task_definition(ctx)

    name = ctx.unique_name("sim2real-behav-svc-nocap-")
    ecs.create_service(
        cluster=cluster, serviceName=name, taskDefinition=family, desiredCount=1,
        launchType="EC2", schedulingStrategy="REPLICA",
        serviceRegistries=[{"registryArn": registry["Arn"], "containerName": container,
                            "containerPort": 80}],
    )
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, name))

    # The scheduler's own event proves it is actively trying, so the zeros below are a refusal
    # and not silence.
    svc = _poll(
        lambda: ecs.describe_services(cluster=cluster, services=[name])["services"][0],
        lambda s: bool(s.get("events")),
        timeout_s=240.0, interval_s=5.0,
        description="the ECS scheduler reported why it could not place the task",
    )
    assert svc["events"], "the scheduler never reported a placement failure"
    assert svc["status"] == "ACTIVE", (
        f"the service status is {svc['status']!r}; it is ACTIVE and well formed — that is what "
        f"makes the unplaced task invisible to an envelope check"
    )
    assert svc["desiredCount"] == 1, f"desiredCount is {svc['desiredCount']!r}, expected 1"
    assert svc["runningCount"] == 0, (
        f"runningCount is {svc['runningCount']!r} on a cluster with no container instance"
    )
    assert svc["pendingCount"] == 0, (
        f"pendingCount is {svc['pendingCount']!r}; with no capacity the task is not pending "
        f"placement, it is unplaceable"
    )
    assert svc["deployments"][0]["rolloutState"] == "IN_PROGRESS", (
        f"the primary deployment reports rolloutState "
        f"{svc['deployments'][0].get('rolloutState')!r}; it must never reach COMPLETED without a "
        f"running task"
    )
    task_arns = ecs.list_tasks(cluster=cluster, serviceName=name)["taskArns"]
    assert task_arns == [], (
        f"ListTasks reports {task_arns!r} for a service that placed nothing"
    )

    # The cross-service half: no task, therefore no Cloud Map registration.
    discovered = sd.discover_instances(
        NamespaceName=ns_name, ServiceName=registry["Name"], HealthStatus="ALL")
    assert discovered.get("Instances") == [], (
        f"the Cloud Map service discovers {discovered.get('Instances')!r} although no ECS task "
        f"ever placed; ECS registers an instance only when a task reaches RUNNING"
    )
    cm_instances = sd.list_instances(ServiceId=registry["Id"]).get("Instances")
    assert cm_instances == [], (
        f"ListInstances reports {cm_instances!r} with no task running"
    )



def _drain_and_delete_ecs_cluster(ecs, cluster, timeout_s=900.0, interval_s=10.0):
    """Stop a cluster's services and tasks, wait until the tasks have stopped, then delete it.

    DeleteCluster is refused while services, tasks or container instances remain, and a running
    task's ENI keeps its VPC from being deleted.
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
            except ClientError:
                pass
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

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
