"""http-namespace-instance-is-discovered-by-api-while-only-the-dns-namespace-gets-a-route53-zone."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-namespace-instance-is-discovered-by-api-while-only-the-dns-namespace-gets-a-route53-zone"
GROUP = "namespace-types"
SERVICES = ["route53", "servicediscovery"]

_LABEL = "sim2real-xsvc-httpns"
_DNS_ADDR = "192.0.2.41"
_HTTP_ADDR = "192.0.2.42"
_SERVICE = "web"


def _until(read, ok, *, what, budget_s=240.0):
    """Read until ``ok(value)`` holds; raise naming the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _finished(sd, op_id):
    """The Cloud Map operation once its status is SUCCESS or FAIL."""
    return _until(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda op: op["Status"] in ("SUCCESS", "FAIL"),
        what=f"operation {op_id} reaching a final status",
    )


def _remove_namespace(sd, create_op_id):
    """Delete the namespace the create operation produced, after that operation settles."""
    op = _finished(sd, create_op_id)
    if op["Status"] != "SUCCESS":
        return
    ns_id = op["Targets"]["NAMESPACE"]
    for attempt in range(8):
        try:
            del_op = sd.delete_namespace(Id=ns_id)["OperationId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NamespaceNotFound":
                return
            if code != "ResourceInUse" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))
            continue
        done = _finished(sd, del_op)
        if done["Status"] != "SUCCESS":
            raise AssertionError(f"namespace {ns_id} delete ended {done['Status']}: {done.get('ErrorMessage')!r}")
        return


def _remove_service(sd, service_id):
    """Deregister every instance and wait for each, then delete the now-empty service."""
    try:
        pages = list(sd.get_paginator("list_instances").paginate(ServiceId=service_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ServiceNotFound":
            return
        raise
    for page in pages:
        for inst in page["Instances"]:
            try:
                op_id = sd.deregister_instance(ServiceId=service_id, InstanceId=inst["Id"])["OperationId"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "InstanceNotFound":
                    continue
                raise
            _finished(sd, op_id)
    for attempt in range(8):
        try:
            sd.delete_service(Id=service_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServiceNotFound":
                return
            if code != "ResourceInUse" or attempt == 7:
                raise
            time.sleep(2 * (attempt + 1))


def _namespace(ctx, sd, create, name, **extra):
    """Create one namespace, register its delete, and return its id once it exists."""
    op_id = create(
        Name=name,
        CreatorRequestId=ctx.unique_name("sim2real-req-"),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
        **extra,
    )["OperationId"]
    ctx.on_cleanup(lambda o=op_id: _remove_namespace(sd, o))
    op = _finished(sd, op_id)
    assert op["Status"] == "SUCCESS", f"creating namespace {name!r} ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    return op["Targets"]["NAMESPACE"]


def _service_with_instance(ctx, sd, ns_id, address, **extra):
    """A service named web in the namespace holding one instance at ``address``."""
    service_id = sd.create_service(
        Name=_SERVICE, NamespaceId=ns_id, Tags=[{"Key": "sim2real", "Value": _LABEL}], **extra
    )["Service"]["Id"]
    ctx.on_cleanup(lambda s=service_id: _remove_service(sd, s))
    op = _finished(
        sd,
        sd.register_instance(
            ServiceId=service_id, InstanceId="node-1", Attributes={"AWS_INSTANCE_IPV4": address}
        )["OperationId"],
    )
    assert op["Status"] == "SUCCESS", f"registering node-1 at {address} ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    return service_id


def _discovered(sd, ns_name):
    """The IPv4 attribute of every instance DiscoverInstances returns for web in ``ns_name``."""
    found = sd.discover_instances(NamespaceName=ns_name, ServiceName=_SERVICE)["Instances"]
    return sorted(i["Attributes"].get("AWS_INSTANCE_IPV4", "") for i in found)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An HTTP namespace's instance is returned by DiscoverInstances, yet Route 53 holds no zone for
    that namespace; a DNS namespace beside it gets a linked Route 53 zone carrying its A record.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/dg/creating-namespaces.html
    """
    sd, r53 = ctx.client("servicediscovery"), ctx.client("route53")
    stem = ctx.unique_name(_LABEL).lower().replace("_", "-")
    dns_name = f"{stem}-dns.example.test"
    http_name = f"{stem}-http.example.test"

    dns_ns = _namespace(ctx, sd, sd.create_public_dns_namespace, dns_name)
    http_ns = _namespace(ctx, sd, sd.create_http_namespace, http_name)
    _service_with_instance(ctx, sd, dns_ns, _DNS_ADDR, DnsConfig={"DnsRecords": [{"Type": "A", "TTL": 30}]})
    _service_with_instance(ctx, sd, http_ns, _HTTP_ADDR)

    # Both namespace types answer API discovery with their own instance.
    for ns_name, addr in ((dns_name, _DNS_ADDR), (http_name, _HTTP_ADDR)):
        got = _until(lambda n=ns_name: _discovered(sd, n), bool, what=f"DiscoverInstances in {ns_name}")
        assert got == [addr], f"DiscoverInstances for {_SERVICE} in {ns_name} returned {got!r}, expected [{addr!r}]"

    http_props = sd.get_namespace(Id=http_ns)["Namespace"]["Properties"]
    assert http_props["HttpProperties"]["HttpName"] == http_name, (
        f"the HTTP namespace's HttpName is {http_props['HttpProperties'].get('HttpName')!r}, expected {http_name!r}"
    )
    assert not http_props.get("DnsProperties", {}).get("HostedZoneId"), (
        f"the HTTP namespace reports a hosted zone: {http_props.get('DnsProperties')!r}"
    )

    zone_id = sd.get_namespace(Id=dns_ns)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    assert zone["Name"] == f"{dns_name}.", f"the DNS namespace's zone is named {zone['Name']!r}, expected {dns_name}."
    assert zone.get("LinkedService", {}).get("ServicePrincipal") == "servicediscovery.amazonaws.com", (
        f"the DNS namespace's zone LinkedService is {zone.get('LinkedService')!r}, expected the Cloud Map principal"
    )
    record_name = f"{_SERVICE}.{dns_name}."
    record = _until(
        lambda: r53.list_resource_record_sets(
            HostedZoneId=zone_id, StartRecordName=record_name, StartRecordType="A", MaxItems="1"
        )["ResourceRecordSets"],
        lambda rrs: bool(rrs) and rrs[0]["Name"] == record_name and rrs[0]["Type"] == "A",
        what=f"an A record {record_name} in the namespace's zone",
    )[0]
    values = [r["Value"] for r in record["ResourceRecords"]]
    assert values == [_DNS_ADDR], f"Route 53 serves {record_name} as {values!r}, expected [{_DNS_ADDR!r}]"

    # Route 53 lists zones by name from the requested name onward, so an exact zone would come first.
    listed = r53.list_hosted_zones_by_name(DNSName=http_name, MaxItems="1")["HostedZones"]
    same_name = [z for z in listed if z["Name"] == f"{http_name}."]
    assert same_name == [], f"Route 53 holds a zone named after the HTTP namespace: {same_name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
