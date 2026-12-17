"""multivalue-service-dns-config-becomes-the-route53-record-sets-of-each-registered-instance."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multivalue-service-dns-config-becomes-the-route53-record-sets-of-each-registered-instance"
GROUP = "dns-records"
SERVICES = ["route53", "servicediscovery"]

_LABEL = "sim2real-xsvc-mvrecords"
_RECORDS = [{"Type": "A", "TTL": 45}, {"Type": "AAAA", "TTL": 75}]
_HOSTS = {
    "box-1": {"AWS_INSTANCE_IPV4": "198.51.100.7", "AWS_INSTANCE_IPV6": "2001:db8::7"},
    "box-2": {"AWS_INSTANCE_IPV4": "198.51.100.8", "AWS_INSTANCE_IPV6": "2001:db8::8"},
}


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, *, within_s, waiting_for, pause_s=2.0):
    """Read until ``ok`` holds; raise with the last value once ``within_s`` has passed."""
    stop = time.monotonic() + within_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"no {waiting_for} within {within_s}s; last read {seen!r}")
        time.sleep(pause_s)


def _finished(sd, op_id):
    return _until(
        lambda: sd.get_operation(OperationId=op_id)["Operation"],
        lambda op: op["Status"] in ("SUCCESS", "FAIL"),
        within_s=300,
        waiting_for=f"terminal status of operation {op_id}",
    )


def _remove_namespace(sd, op_id):
    """Delete the namespace the create operation produced, retrying while services still hold it."""
    op = _finished(sd, op_id)
    if op["Status"] != "SUCCESS":
        return
    ns_id = op["Targets"]["NAMESPACE"]
    for attempt in range(10):
        try:
            del_op = sd.delete_namespace(Id=ns_id)["OperationId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NamespaceNotFound":
                return
            if code != "ResourceInUse" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 20))
            continue
        status = _finished(sd, del_op)["Status"]
        assert status == "SUCCESS", f"namespace delete ended {status!r}"
        return


def _remove_service(sd, svc_id):
    """Deregister every instance left in the service, then delete it once it is free."""
    for attempt in range(10):
        try:
            for page in sd.get_paginator("list_instances").paginate(ServiceId=svc_id):
                for item in page["Instances"]:
                    try:
                        op_id = sd.deregister_instance(ServiceId=svc_id, InstanceId=item["Id"])["OperationId"]
                        _finished(sd, op_id)
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "InstanceNotFound":
                            raise
            sd.delete_service(Id=svc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ServiceNotFound":
                return
            if code != "ResourceInUse" or attempt == 9:
                raise
            time.sleep(min(2**attempt, 20))



def _public_namespace(ctx, sd, r53, prefix):
    """A public DNS namespace under example.test; returns its name, id and hosted zone id."""
    zone = ctx.unique_name(prefix).lower().replace("_", "-") + ".example.test"
    ns_op = sd.create_public_dns_namespace(
        Name=zone, CreatorRequestId=ctx.unique_name("ns-"), Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["OperationId"]
    ctx.on_cleanup(lambda: _remove_namespace(sd, ns_op))
    done = _finished(sd, ns_op)
    assert done["Status"] == "SUCCESS", f"public namespace create ended {done['Status']!r}"
    ns_id = done["Targets"]["NAMESPACE"]
    zone_id = sd.get_namespace(Id=ns_id)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]
    return zone, ns_id, zone_id


def _register(sd, svc_id, inst, attrs):
    status = _finished(sd, sd.register_instance(ServiceId=svc_id, InstanceId=inst, Attributes=attrs)["OperationId"])
    assert status["Status"] == "SUCCESS", f"registering {inst} ended {status['Status']!r}"


def _zone_records(r53, zone_id):
    """Every record set in the zone except its apex NS and SOA, as one list."""
    out = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        out += [rr for rr in page["ResourceRecordSets"] if rr["Type"] not in ("NS", "SOA")]
    return out


def _expected(fqdn):
    """The record sets the DNS configuration implies: one per instance and record type."""
    ttl = {r["Type"]: r["TTL"] for r in _RECORDS}
    key = {"A": "AWS_INSTANCE_IPV4", "AAAA": "AWS_INSTANCE_IPV6"}
    return sorted(
        (fqdn + ".", rtype, inst, True, ttl[rtype], attrs[key[rtype]])
        for inst, attrs in _HOSTS.items()
        for rtype in ("A", "AAAA")
    )


def _shape(rr):
    values = [v["Value"] for v in rr.get("ResourceRecords", [])]
    return (rr["Name"].lower(), rr["Type"], rr.get("SetIdentifier"), rr.get("MultiValueAnswer"), rr.get("TTL"),
            values[0] if len(values) == 1 else values)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateService echoes a MULTIVALUE A+AAAA DnsConfig, and Route 53 then holds one multivalue
    record set per registered instance and type, named for the service, with each type's own TTL.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/dg/services-route53.html
    """
    sd, r53 = ctx.client("servicediscovery"), ctx.client("route53")
    zone, ns_id, zone_id = _public_namespace(ctx, sd, r53, "sim2real-xsvc-mv-")

    svc = sd.create_service(
        Name="orders", NamespaceId=ns_id,
        DnsConfig={"RoutingPolicy": "MULTIVALUE", "DnsRecords": _RECORDS},
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Service"]
    ctx.on_cleanup(lambda sid=svc["Id"]: _remove_service(sd, sid))
    echoed = svc["DnsConfig"]
    assert echoed.get("NamespaceId") == ns_id, f"DnsConfig.NamespaceId should name the namespace, got {echoed!r}"
    assert echoed.get("RoutingPolicy") == "MULTIVALUE", f"RoutingPolicy echoed as {echoed.get('RoutingPolicy')!r}"
    assert echoed.get("DnsRecords") == _RECORDS, f"DnsRecords echoed as {echoed.get('DnsRecords')!r}"
    early = _zone_records(r53, zone_id)
    assert early == [], f"the zone should hold no service record set before any registration, got {early!r}"

    for inst, attrs in _HOSTS.items():
        _register(sd, svc["Id"], inst, attrs)

    fqdn = f"orders.{zone}"
    want = _expected(fqdn)
    got = _until(lambda: sorted(_shape(rr) for rr in _zone_records(r53, zone_id)), lambda s: s == want,
                 within_s=120, waiting_for="one multivalue record set per instance and type")
    sets = _zone_records(r53, zone_id)
    assert all("HealthCheckId" not in rr and "Weight" not in rr for rr in sets), (
        f"a service with no health check configuration publishes plain multivalue record sets, got {sets!r}"
    )
    assert len(got) == 2 * len(_HOSTS), f"expected {2 * len(_HOSTS)} record sets, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
