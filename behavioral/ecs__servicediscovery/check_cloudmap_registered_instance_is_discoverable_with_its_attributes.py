"""cloudmap-registered-instance-is-discoverable-with-its-attributes."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudmap-registered-instance-is-discoverable-with-its-attributes"
GROUP = "cloudmap-discovery"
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


def _vpc(ctx) -> str:
    """A VPC of the check's own, with the DNS attributes CreatePrivateDnsNamespace needs."""
    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-vpc-")},
            {"Key": "sim2real", "Value": CHECK},
        ]},
    ])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ctx, vpc_id))
    _poll(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0]["State"], lambda s: s == "available",
          timeout_s=60.0, interval_s=2.0, description=f"vpc {vpc_id} available")
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    return vpc_id


def _delete_vpc(ctx, vpc_id: str) -> None:
    """DeleteVpc raises DependencyViolation until every ENI tied to it (the namespace's) clears."""
    ec2 = ctx.client("ec2")
    deadline = time.monotonic() + 150.0
    while True:
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(8)


def _namespace(ctx) -> tuple[str, str]:
    """A private-DNS Cloud Map namespace, waited to SUCCESS. Returns (id, name).

    CreatePrivateDnsNamespace is ASYNCHRONOUS: it returns only an OperationId and the namespace
    does not exist until GetOperation reports SUCCESS. Measured 36-40 s on real AWS.
    """
    sd = ctx.client("servicediscovery")
    vpc = _vpc(ctx)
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


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """RegisterInstance converges through its own async operation and the instance becomes
    discoverable with every attribute intact and a bumped InstancesRevision, agreeing with the
    independent ListInstances control surface.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/api/API_DiscoverInstances.html
    """
    sd = ctx.client("servicediscovery")
    ns_id, ns_name = _namespace(ctx)
    service = _sd_service(ctx, ns_id)

    before = sd.discover_instances(NamespaceName=ns_name, ServiceName=service["Name"])
    assert before.get("Instances") == [], (
        f"a fresh Cloud Map service already discovers {before.get('Instances')!r}"
    )
    baseline_revision = before["InstancesRevision"]

    instance = "sim2real-behav-inst-1"
    attributes = {"AWS_INSTANCE_IPV4": "10.0.0.42", "AWS_INSTANCE_PORT": "8080",
                  "sim2real": "probe"}
    op_id = sd.register_instance(
        ServiceId=service["Id"], InstanceId=instance, Attributes=attributes)["OperationId"]
    operation = _poll(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda o: o["Status"] in ("SUCCESS", "FAIL"),
        timeout_s=180.0, interval_s=3.0,
        description=f"RegisterInstance operation {op_id} reached a terminal state",
    )
    assert operation["Status"] == "SUCCESS", (
        f"RegisterInstance ended {operation['Status']!r}: {operation.get('ErrorMessage')!r}"
    )
    assert operation["Type"] == "REGISTER_INSTANCE", (
        f"the operation Type is {operation.get('Type')!r}, expected REGISTER_INSTANCE"
    )

    discovered = _poll(
        lambda: sd.discover_instances(NamespaceName=ns_name, ServiceName=service["Name"]),
        lambda d: len(d.get("Instances") or []) == 1,
        timeout_s=180.0, interval_s=3.0, description="the instance is discoverable",
    )
    found = discovered["Instances"][0]
    assert found["InstanceId"] == instance, (
        f"DiscoverInstances found InstanceId {found['InstanceId']!r}, expected {instance!r}"
    )
    assert found["Attributes"] == attributes, (
        f"the discovered attributes are {found['Attributes']!r}, expected {attributes!r} — the "
        f"custom key must survive alongside the two AWS_ ones"
    )
    assert found["NamespaceName"] == ns_name and found["ServiceName"] == service["Name"], (
        f"DiscoverInstances reports namespace/service {found['NamespaceName']!r} / "
        f"{found['ServiceName']!r}, expected {ns_name!r} / {service['Name']!r}"
    )
    assert discovered["InstancesRevision"] != baseline_revision, (
        f"InstancesRevision is still {discovered['InstancesRevision']!r} after a registration; it "
        f"must advance from the empty-service baseline {baseline_revision!r}"
    )
    assert sd.discover_instances_revision(
        NamespaceName=ns_name, ServiceName=service["Name"],
    )["InstancesRevision"] == discovered["InstancesRevision"], (
        "DiscoverInstancesRevision disagrees with the revision DiscoverInstances just returned"
    )

    control = sd.list_instances(ServiceId=service["Id"])["Instances"]
    assert [i["Id"] for i in control] == [instance], (
        f"the ListInstances control surface reports {[i['Id'] for i in control]!r}, expected "
        f"[{instance!r}] — discovery and listing must read one store"
    )
    assert control[0]["Attributes"] == attributes, (
        f"ListInstances reports attributes {control[0]['Attributes']!r}, expected {attributes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
