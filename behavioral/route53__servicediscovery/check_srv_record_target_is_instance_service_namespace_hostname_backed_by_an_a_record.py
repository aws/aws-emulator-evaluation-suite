"""srv-record-target-is-instance-service-namespace-hostname-backed-by-an-a-record."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "srv-record-target-is-instance-service-namespace-hostname-backed-by-an-a-record"
GROUP = "cloud-map-dns"
SERVICES = ["route53", "servicediscovery"]

_TAG = [{"Key": "sim2real", "Value": "srv-record-target-hostname"}]
_PORTS = {"alpha": "8443", "beta": "9443"}
_ADDRS = {"alpha": "192.0.2.51", "beta": "192.0.2.52"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _finish(sd, operation_id: str, budget_s: float = 240.0) -> dict:
    """The operation once it is SUCCESS or FAIL; raise if it is still pending at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        op = sd.get_operation(OperationId=operation_id)["Operation"]
        if op["Status"] in ("SUCCESS", "FAIL"):
            return op
        if time.monotonic() > deadline:
            raise AssertionError(f"operation still {op['Status']!r} after {budget_s}s")
        time.sleep(2)


def _remove_namespace(sd, ns_id: str) -> None:
    op = _finish(sd, sd.delete_namespace(Id=ns_id)["OperationId"])
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"namespace delete ended {op['Status']!r}: {op.get('ErrorCode')!r}")


def _deregister(sd, svc_id: str, instance_id: str) -> None:
    op = _finish(sd, sd.deregister_instance(ServiceId=svc_id, InstanceId=instance_id)["OperationId"])
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"deregistration ended {op['Status']!r}: {op.get('ErrorCode')!r}")


def _zone_records(r53, zone_id: str) -> dict:
    """{(name, type, set identifier): sorted values} for every SRV and A record set in the zone."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Type"] in ("SRV", "A"):
                key = (rrset["Name"], rrset["Type"], rrset.get("SetIdentifier"))
                out[key] = sorted(r["Value"] for r in rrset.get("ResourceRecords", []))
    return out


def _converge(r53, zone_id: str, want: dict, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = _zone_records(r53, zone_id)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"SRV/A record sets expected {want!r}, last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """In an SRV+A service each instance's Route 53 SRV value is "1 1 <port> <instance>.<service>.<ns>."
    and an A record at that hostname carries its address, so the SRV target resolves in the zone;
    deregistering one instance removes all of its record sets and leaves the other's.
    """
    sd = ctx.client("servicediscovery")
    r53 = ctx.client("route53")
    ns_name = f"{ctx.unique_name('sim2real-xsvc-')}.example.test"
    svc_name = ctx.unique_name("sim2real-srv-")
    ids = {k: ctx.unique_name(f"sim2real-{k}-") for k in _PORTS}

    ns_op = _finish(sd, sd.create_public_dns_namespace(
        Name=ns_name, CreatorRequestId=ctx.unique_name("sim2real-req-"), Tags=_TAG
    )["OperationId"])
    assert ns_op["Status"] == "SUCCESS", f"namespace creation ended {ns_op!r}"
    ns_id = ns_op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(_teardown(lambda: _remove_namespace(sd, ns_id), "NamespaceNotFound"))
    zone_id = sd.get_namespace(Id=ns_id)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]

    svc_id = sd.create_service(
        Name=svc_name,
        NamespaceId=ns_id,
        DnsConfig={
            "RoutingPolicy": "MULTIVALUE",
            "DnsRecords": [{"Type": "SRV", "TTL": 60}, {"Type": "A", "TTL": 60}],
        },
        Tags=_TAG,
    )["Service"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sd.delete_service(Id=svc_id), "ServiceNotFound"))

    for key, instance_id in ids.items():
        op_id = sd.register_instance(
            ServiceId=svc_id,
            InstanceId=instance_id,
            Attributes={"AWS_INSTANCE_IPV4": _ADDRS[key], "AWS_INSTANCE_PORT": _PORTS[key]},
        )["OperationId"]
        ctx.on_cleanup(_teardown(lambda i=instance_id: _deregister(sd, svc_id, i), "InstanceNotFound"))
        op = _finish(sd, op_id)
        assert op["Status"] == "SUCCESS", f"registering {key} ended {op['Status']!r}"

    service_fqdn = f"{svc_name}.{ns_name}."
    want = {}
    for key, instance_id in ids.items():
        host = f"{instance_id}.{svc_name}.{ns_name}."
        want[(service_fqdn, "SRV", instance_id)] = [f"1 1 {_PORTS[key]} {host}"]
        want[(service_fqdn, "A", instance_id)] = [_ADDRS[key]]
        want[(host, "A", instance_id)] = [_ADDRS[key]]
    got = _converge(r53, zone_id, want)

    for key, instance_id in ids.items():
        target = got[(service_fqdn, "SRV", instance_id)][0].split(" ")[3]
        backing = [k for k in got if k[1] == "A" and k[0] == target]
        assert [got[k] for k in backing] == [[_ADDRS[key]]], (
            f"the SRV target {target!r} must be backed by exactly one A record set with {_ADDRS[key]!r}, "
            f"got {[got[k] for k in backing]!r}"
        )

    _deregister(sd, svc_id, ids["alpha"])
    beta = ids["beta"]
    left = {k: v for k, v in want.items() if k[2] == beta}
    _converge(r53, zone_id, left)
    listed = sorted(i["Id"] for i in sd.list_instances(ServiceId=svc_id)["Instances"])
    assert listed == [beta], f"ListInstances must keep only the remaining instance, got {len(listed)} ids"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
