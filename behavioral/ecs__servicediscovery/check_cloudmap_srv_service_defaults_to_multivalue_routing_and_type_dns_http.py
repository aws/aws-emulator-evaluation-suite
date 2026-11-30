"""cloudmap-srv-service-defaults-to-multivalue-routing-and-type-dns-http."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudmap-srv-service-defaults-to-multivalue-routing-and-type-dns-http"
GROUP = "cloudmap-config"
SERVICES = ['servicediscovery']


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
    """Retries ResourceInUse until every Cloud Map service inside it is gone; anything else raises."""
    sd = ctx.client("servicediscovery")
    last = None
    for _ in range(18):
        try:
            sd.delete_namespace(Id=ns_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NamespaceNotFound":
                return
            if code != "ResourceInUse":
                raise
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
    last = None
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
            code = exc.response["Error"]["Code"]
            if code == "ServiceNotFound":
                return
            if code != "ResourceInUse":
                raise
            last = exc
            time.sleep(8)
    raise last


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Cloud Map service created with one SRV record and a custom health check reports Type
    DNS_HTTP, a MULTIVALUE routing policy though none was sent, and no HealthCheckConfig since a
    custom heartbeat was chosen instead.
    """
    sd = ctx.client("servicediscovery")
    ns_id, ns_name = _namespace(ctx)
    created = _sd_service(ctx, ns_id, record_type="SRV", custom_health=True)

    got = sd.get_service(Id=created["Id"])["Service"]
    assert got["Type"] == "DNS_HTTP", (
        f"the service Type is {got.get('Type')!r}; real AWS reports DNS_HTTP for a DNS-backed "
        f"service, not the namespace's DNS_PRIVATE"
    )
    assert got["DnsConfig"]["RoutingPolicy"] == "MULTIVALUE", (
        f"DnsConfig.RoutingPolicy is {got['DnsConfig'].get('RoutingPolicy')!r}; MULTIVALUE is the "
        f"default and it was never sent"
    )
    assert got["DnsConfig"]["DnsRecords"] == [{"Type": "SRV", "TTL": 60}], (
        f"DnsConfig.DnsRecords is {got['DnsConfig']['DnsRecords']!r}, expected the single SRV "
        f"record declared"
    )
    assert got["DnsConfig"]["NamespaceId"] == ns_id, (
        f"DnsConfig.NamespaceId is {got['DnsConfig'].get('NamespaceId')!r}; real AWS fills it in "
        f"from the service's namespace even when the caller omits it, expected {ns_id!r}"
    )
    assert got["HealthCheckCustomConfig"] == {"FailureThreshold": 1}, (
        f"HealthCheckCustomConfig is {got.get('HealthCheckCustomConfig')!r}, expected "
        f"{{'FailureThreshold': 1}}"
    )
    assert "HealthCheckConfig" not in got, (
        f"HealthCheckConfig is {got.get('HealthCheckConfig')!r} on a service that chose a custom "
        f"heartbeat; the two are mutually exclusive and the unused one must stay absent"
    )
    account = ctx.account
    assert got["ResourceOwner"] == account and got["CreatedByAccount"] == account, (
        f"ResourceOwner/CreatedByAccount read {got.get('ResourceOwner')!r} / "
        f"{got.get('CreatedByAccount')!r}, expected {account!r}"
    )
    assert got["CreatorRequestId"], (
        f"CreatorRequestId is {got.get('CreatorRequestId')!r}; real AWS mints one when the caller "
        f"omits it, and it is what makes CreateService idempotent"
    )
    namespace = sd.get_namespace(Id=ns_id)["Namespace"]
    assert namespace["Name"] == ns_name, (
        f"GetNamespace reports Name {namespace.get('Name')!r}, expected the created {ns_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
