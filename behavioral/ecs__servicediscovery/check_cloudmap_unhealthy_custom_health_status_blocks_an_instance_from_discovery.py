"""cloudmap-unhealthy-custom-health-status-blocks-an-instance-from-discovery."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudmap-unhealthy-custom-health-status-blocks-an-instance-from-discovery"
GROUP = "cloudmap-discovery"
SERVICES = ['servicediscovery']


def _health(sd, service_id: str) -> dict:
    """GetInstancesHealthStatus, tolerating the lazy-creation window.

    Real AWS raises InstanceNotFound for ~18 s after a successful RegisterInstance, before the
    health surface for the service exists at all. An empty dict lets the caller poll for the real
    answer instead of erroring out inside it.
    """
    try:
        return sd.get_instances_health_status(ServiceId=service_id).get("Status") or {}
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("InstanceNotFound", "ServiceNotFound"):
            return {}
        raise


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
    for attempt in range(18):
        try:
            sd.delete_namespace(Id=ns_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NamespaceNotFound":
                return
            if exc.response["Error"]["Code"] != "ResourceInUse" or attempt == 17:
                raise
            time.sleep(8)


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
    for attempt in range(18):
        try:
            for inst in sd.list_instances(ServiceId=service_id).get("Instances") or []:
                try:
                    sd.deregister_instance(ServiceId=service_id, InstanceId=inst["Id"])
                except ClientError as exc:
                    if exc.response["Error"]["Code"] not in ("InstanceNotFound", "ServiceNotFound"):
                        raise
            sd.delete_service(Id=service_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServiceNotFound":
                return
            if exc.response["Error"]["Code"] != "ResourceInUse" or attempt == 17:
                raise
            time.sleep(8)


@tags("axis:negative-delivery", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Flipping a custom health status to UNHEALTHY hides the instance from the default
    DiscoverInstances while HealthStatus=ALL proves it is still registered, and flipping the
    status back restores default discoverability.
    """
    sd = ctx.client("servicediscovery")
    ns_id, ns_name = _namespace(ctx)
    service = _sd_service(ctx, ns_id, custom_health=True)
    instance = "sim2real-behav-health-1"

    op_id = sd.register_instance(
        ServiceId=service["Id"], InstanceId=instance,
        Attributes={"AWS_INSTANCE_IPV4": "10.0.0.77", "AWS_INSTANCE_PORT": "8080"})["OperationId"]
    _poll(
        lambda: sd.get_operation(OperationId=op_id)["Operation"]["Status"],
        lambda s: s == "SUCCESS", timeout_s=180.0, interval_s=3.0,
        description="the instance registered",
    )

    # The health surface is created LAZILY: GetInstancesHealthStatus raises InstanceNotFound for
    # ~18 s after a successful registration, and UpdateInstanceCustomHealthStatus raises
    # ServiceNotFound if called inside that window. Poll before touching it.
    healthy = _poll(
        lambda: _health(sd, service["Id"]),
        lambda got: got.get(instance) == "HEALTHY",
        timeout_s=180.0, interval_s=3.0,
        description="the custom health surface initialises the instance HEALTHY",
    )
    assert healthy == {instance: "HEALTHY"}, (
        f"the initial health status is {healthy!r}; a custom-health instance starts HEALTHY"
    )
    visible = _poll(
        lambda: [i["InstanceId"] for i in sd.discover_instances(
            NamespaceName=ns_name, ServiceName=service["Name"]).get("Instances") or []],
        lambda got: got == [instance],
        timeout_s=180.0, interval_s=3.0,
        description="the POSITIVE CONTROL: the healthy instance is discoverable by default",
    )
    assert visible == [instance], f"the healthy instance discovers as {visible!r}"

    # Break exactly one thing: the custom health status.
    sd.update_instance_custom_health_status(
        ServiceId=service["Id"], InstanceId=instance, Status="UNHEALTHY")
    _poll(
        lambda: _health(sd, service["Id"]),
        lambda got: got.get(instance) == "UNHEALTHY",
        timeout_s=180.0, interval_s=3.0, description="the health status reads UNHEALTHY",
    )
    # BOTH filtered views are polled together, and they do NOT converge simultaneously: measured,
    # the default view went empty while an explicit HealthStatus=HEALTHY query still served the
    # instance for a few more seconds. Reading either one once records a race as a fidelity gap.
    suppressed = _poll(
        lambda: (sd.discover_instances(
                     NamespaceName=ns_name, ServiceName=service["Name"]).get("Instances") or [],
                 sd.discover_instances(
                     NamespaceName=ns_name, ServiceName=service["Name"],
                     HealthStatus="HEALTHY").get("Instances") or []),
        lambda got: got == ([], []),
        timeout_s=180.0, interval_s=3.0,
        description="both the default and the HealthStatus=HEALTHY view suppress the unhealthy "
                    "instance",
    )
    assert suppressed == ([], []), (
        f"the default DiscoverInstances returns {suppressed[0]!r} and HealthStatus=HEALTHY returns "
        f"{suppressed[1]!r} for an instance marked UNHEALTHY; both must be empty"
    )

    # The DIFFERENTIAL BARRIER: it is still registered, so the empty result above is suppression
    # and not deletion.
    everything = sd.discover_instances(
        NamespaceName=ns_name, ServiceName=service["Name"], HealthStatus="ALL")["Instances"]
    assert [i["InstanceId"] for i in everything] == [instance], (
        f"HealthStatus=ALL reports {[i['InstanceId'] for i in everything]!r}; the instance must "
        f"still be registered, or the suppression above is indistinguishable from a deregistration"
    )
    assert everything[0]["HealthStatus"] == "UNHEALTHY", (
        f"under HealthStatus=ALL the instance reports HealthStatus "
        f"{everything[0].get('HealthStatus')!r}, expected UNHEALTHY"
    )

    # REPAIR the one broken thing and require the same query to serve it again.
    sd.update_instance_custom_health_status(
        ServiceId=service["Id"], InstanceId=instance, Status="HEALTHY")
    restored = _poll(
        lambda: [i["InstanceId"] for i in sd.discover_instances(
            NamespaceName=ns_name, ServiceName=service["Name"]).get("Instances") or []],
        lambda got: got == [instance],
        timeout_s=180.0, interval_s=3.0,
        description="repairing the health status restores default discoverability",
    )
    assert restored == [instance], (
        f"after being set back to HEALTHY the instance discovers as {restored!r}; without this "
        f"step the suppression could have been any unrelated failure"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
