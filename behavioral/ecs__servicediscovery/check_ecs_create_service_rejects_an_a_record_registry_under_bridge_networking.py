"""ecs-create-service-rejects-an-a-record-registry-under-bridge-networking."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecs-create-service-rejects-an-a-record-registry-under-bridge-networking"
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
    ClusterContainsServicesException, and on_cleanup runs LIFO so the service delete has usually
    but not always drained by the time this runs.
    """
    ecs = ctx.client("ecs")
    name = ctx.unique_name("sim2real-behav-ecs-cl-")
    ecs.create_cluster(clusterName=name, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _delete_cluster(ctx, name))
    return name


def _delete_cluster(ctx, name: str) -> None:
    ecs = ctx.client("ecs")
    last: ClientError | None = None
    for _ in range(30):
        try:
            for arn in ecs.list_container_instances(cluster=name)["containerInstanceArns"]:
                ecs.deregister_container_instance(cluster=name, containerInstance=arn, force=True)
            ecs.delete_cluster(cluster=name)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundException":
                return
            last = exc
            time.sleep(10)
    raise last


def _namespace(ctx) -> tuple[str, str]:
    """A private-DNS Cloud Map namespace, waited to SUCCESS. Returns (id, name).

    CreatePrivateDnsNamespace is ASYNCHRONOUS: it returns only an OperationId and the namespace
    does not exist until GetOperation reports SUCCESS. Measured 36-40 s on real AWS.
    """
    sd = ctx.client("servicediscovery")
    vpc = ctx.network().vpc_id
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
    last: ClientError | None = None
    for _ in range(18):
        try:
            sd.delete_namespace(Id=ns_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NamespaceNotFound":
                return
            last = exc
            time.sleep(8)
    raise last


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

    Retries, because an ECS service that owned an auto-registered instance deregisters it
    ASYNCHRONOUSLY — measured ~45 s after desiredCount reached 0.
    """
    sd = ctx.client("servicediscovery")
    last: ClientError | None = None
    for _ in range(18):
        try:
            for inst in sd.list_instances(ServiceId=service_id).get("Instances") or []:
                try:
                    sd.deregister_instance(ServiceId=service_id, InstanceId=inst["Id"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "InstanceNotFound":
                        raise
            sd.delete_service(Id=service_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServiceNotFound":
                return
            last = exc
            time.sleep(8)
    raise last


def _task_definition(ctx, memory: int = 128) -> tuple[str, str]:
    """A bridge/EC2 task definition running nginx from the public ECR mirror.

    Returns (family, containerName). hostPort 0 asks ECS for an ephemeral host port, which is what
    makes the Cloud Map SRV registration carry a port the caller never chose.
    """
    ecs = ctx.client("ecs")
    family = ctx.unique_name("sim2real-behav-td-")
    container = "sim2real-app"
    ecs.register_task_definition(
        family=family, networkMode="bridge", requiresCompatibilities=["EC2"],
        containerDefinitions=[{
            "name": container,
            "image": "public.ecr.aws/docker/library/nginx:1.27",
            "essential": True, "cpu": 128, "memory": memory,
            "portMappings": [{"containerPort": 80, "hostPort": 0, "protocol": "tcp"}],
        }],
    )
    ctx.on_cleanup(lambda: _drop_task_definitions(ctx, family))
    return family, container


def _drop_task_definitions(ctx, family: str) -> None:
    ecs = ctx.client("ecs")
    last: ClientError | None = None
    for _ in range(6):
        try:
            for page in ecs.get_paginator("list_task_definitions").paginate(familyPrefix=family):
                for arn in page["taskDefinitionArns"]:
                    ecs.deregister_task_definition(taskDefinition=arn)
                    ecs.delete_task_definitions(taskDefinitions=[arn])
            return
        except ClientError as exc:
            last = exc
            time.sleep(5)
    raise last


def _service_names(ctx, cluster: str) -> list[str]:
    """Every service name on the cluster, PAGINATED. The account is shared, so page one is not it."""
    ecs = ctx.client("ecs")
    assert ecs.can_paginate("list_services") is True, (
        "ecs.can_paginate('list_services') is False; real botocore declares a paginator "
        "for ECS ListServices, and the account is shared so page one is not the answer"
    )
    names = []
    for page in ecs.get_paginator("list_services").paginate(cluster=cluster):
        names.extend(arn.rsplit("/", 1)[-1] for arn in page["serviceArns"])
    return names


def _drop_service(ctx, cluster: str, service: str) -> None:
    ecs = ctx.client("ecs")
    try:
        ecs.update_service(cluster=cluster, service=service, desiredCount=0)
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ServiceNotFoundException",
                                                 "ServiceNotActiveException",
                                                 "ClusterNotFoundException"):
            raise


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Cloud Map service publishing an A record is rejected as a bridge-mode service registry,
    with the exact message naming the record type, while an otherwise identical SRV one is
    accepted.
    """
    ecs = ctx.client("ecs")
    cluster = _cluster(ctx)
    ns_id, _ = _namespace(ctx)
    registry = _sd_service(ctx, ns_id)
    family, container = _task_definition(ctx)
    triplet = {"registryArn": registry["Arn"], "containerName": container, "containerPort": 80}

    # Positive control, in this file: the intact triplet is accepted.
    control = ctx.unique_name("sim2real-behav-svc-ok-")
    ecs.create_service(cluster=cluster, serviceName=control, taskDefinition=family,
                       desiredCount=0, launchType="EC2", serviceRegistries=[triplet])
    ctx.on_cleanup(lambda: _drop_service(ctx, cluster, control))
    assert ecs.describe_services(cluster=cluster, services=[control])[
        "services"][0]["serviceRegistries"] == [triplet], (
        "the positive control service did not store the registry triplet, so the rejection below "
        "proves nothing"
    )

    # Break exactly one thing: the registry publishes an A record instead of SRV. Measured: a
    # Cloud Map service this fresh can momentarily pass ECS's registry-type check before the
    # rejection it is the subject of catches up, so retry while it keeps accepting, with cleanup
    # registered for every stray acceptance.
    response = None
    rejected = None
    a_record = _sd_service(ctx, ns_id, record_type="A", custom_health=False)
    left = ctx.time_left()
    deadline = time.monotonic() + (80.0 if left is None else min(80.0, left))
    while True:
        rejected = ctx.unique_name("sim2real-behav-svc-bad-")
        # Registered before the call: a rejected CreateService can still leave a service row
        # behind, and _drop_service tolerates one that was never created.
        ctx.on_cleanup(lambda s=rejected: _drop_service(ctx, cluster, s))
        try:
            ecs.create_service(
                cluster=cluster, serviceName=rejected, taskDefinition=family, desiredCount=0,
                launchType="EC2",
                serviceRegistries=[{"registryArn": a_record["Arn"], "containerName": container,
                                    "containerPort": 80}])
        except ClientError as exc:
            response = exc.response
            break
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert response is not None, (
        "real AWS accepted an A-record registry under bridge networking on every attempt; "
        "it never rejected one"
    )
    got = (response["Error"]["Code"], response["Error"]["Message"])
    want = ("InvalidParameterException",
            "The specified serviceRegistries value is configured to use a type 'A' DNS "
            "record, which is not supported when specifying 'host' or 'bridge' for "
            "networkMode. Change to 'SRV' record, which is the supported DNS record type. "
            f"Registry: {a_record['Arn']}")
    assert got == want, f"an A-record registry under bridge networking raised {got!r}, want {want!r}"

    names = _service_names(ctx, cluster)
    assert rejected not in names, (
        f"the rejected service {rejected!r} exists on the cluster: {names!r}"
    )
    assert control in names, f"the positive control {control!r} is missing from {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
