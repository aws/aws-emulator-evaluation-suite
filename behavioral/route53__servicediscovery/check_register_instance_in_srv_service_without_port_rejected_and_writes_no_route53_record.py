"""register-instance-in-srv-service-without-port-rejected-and-writes-no-route53-record."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-instance-in-srv-service-without-port-rejected-and-writes-no-route53-record"
GROUP = "cloud-map-dns"
SERVICES = ["route53", "servicediscovery"]

_TAG = [{"Key": "sim2real", "Value": "srv-register-without-port"}]
_CONTROL_IP = "192.0.2.61"
_REFUSED_IP = "192.0.2.62"
_PORT = "7443"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected RegisterInstance to be refused, it answered {result!r}")


def _done(sd, operation_id: str, budget_s: float = 240.0) -> dict:
    """Poll GetOperation to SUCCESS or FAIL within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        op = sd.get_operation(OperationId=operation_id)["Operation"]
        if op["Status"] in ("SUCCESS", "FAIL"):
            return op
        if time.monotonic() > deadline:
            raise AssertionError(f"operation still {op['Status']!r} after {budget_s}s")
        time.sleep(2)


def _delete_ns(sd, ns_id: str) -> None:
    op = _done(sd, sd.delete_namespace(Id=ns_id)["OperationId"])
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"namespace delete ended {op['Status']!r}: {op.get('ErrorCode')!r}")


def _unregister(sd, svc_id: str, instance_id: str) -> None:
    op = _done(sd, sd.deregister_instance(ServiceId=svc_id, InstanceId=instance_id)["OperationId"])
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"deregistration ended {op['Status']!r}: {op.get('ErrorCode')!r}")


def _sets_for(r53, zone_id: str, set_id: str) -> list:
    """Every (name, type, values) record set in the zone whose SetIdentifier is ``set_id``."""
    out = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset.get("SetIdentifier") == set_id:
                values = sorted(r["Value"] for r in rrset.get("ResourceRecords", []))
                out.append((rrset["Name"], rrset["Type"], values))
    return sorted(out)


def _await_sets(r53, zone_id: str, set_id: str, want: list, budget_s: float = 180.0) -> float:
    """Seconds until the zone's record sets for ``set_id`` equal ``want``; raise at the deadline."""
    start = time.monotonic()
    while True:
        got = _sets_for(r53, zone_id, set_id)
        if got == want:
            return time.monotonic() - start
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"record sets expected {want!r}, last read {got!r}")
        time.sleep(2)


def _expected(svc_name: str, ns_name: str, instance_id: str, address: str) -> list:
    """The SRV value at the service name and the A record Cloud Map adds at the SRV target host."""
    host = f"{instance_id}.{svc_name}.{ns_name}."
    return sorted([
        (host, "A", [address]),
        (f"{svc_name}.{ns_name}.", "SRV", [f"1 1 {_PORT} {host}"]),
    ])


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterInstance into an SRV service without AWS_INSTANCE_PORT is refused with InvalidInput and
    Route 53 gets no record set for that instance, while a sibling with a port gets its SRV and A sets and
    the same id registers once the port is supplied.
    """
    sd = ctx.client("servicediscovery")
    r53 = ctx.client("route53")
    ns_name = f"{ctx.unique_name('sim2real-xsvc-')}.example.test"
    svc_name = ctx.unique_name("sim2real-srvp-")
    control_id = ctx.unique_name("sim2real-ok-")
    refused_id = ctx.unique_name("sim2real-noport-")

    ns_op = _done(sd, sd.create_public_dns_namespace(
        Name=ns_name, CreatorRequestId=ctx.unique_name("sim2real-req-"), Tags=_TAG
    )["OperationId"])
    assert ns_op["Status"] == "SUCCESS", f"namespace creation ended {ns_op!r}"
    ns_id = ns_op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(_teardown(lambda: _delete_ns(sd, ns_id), "NamespaceNotFound"))
    zone_id = sd.get_namespace(Id=ns_id)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]

    svc_id = sd.create_service(
        Name=svc_name,
        NamespaceId=ns_id,
        DnsConfig={"RoutingPolicy": "MULTIVALUE", "DnsRecords": [{"Type": "SRV", "TTL": 60}]},
        Tags=_TAG,
    )["Service"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sd.delete_service(Id=svc_id), "ServiceNotFound"))

    ok_op = sd.register_instance(
        ServiceId=svc_id,
        InstanceId=control_id,
        Attributes={"AWS_INSTANCE_IPV4": _CONTROL_IP, "AWS_INSTANCE_PORT": _PORT},
    )["OperationId"]
    ctx.on_cleanup(_teardown(lambda: _unregister(sd, svc_id, control_id), "InstanceNotFound"))
    assert _done(sd, ok_op)["Status"] == "SUCCESS", "the control registration must succeed"

    # The refused call is still covered by a deregistration should a target accept it.
    ctx.on_cleanup(_teardown(lambda: _unregister(sd, svc_id, refused_id), "InstanceNotFound"))
    got = _refusal(lambda: sd.register_instance(
        ServiceId=svc_id, InstanceId=refused_id, Attributes={"AWS_INSTANCE_IPV4": _REFUSED_IP}
    ))
    want_refusal = ("InvalidInput", "Required attribute(s) AWS_INSTANCE_PORT are missing.")
    assert got == want_refusal, f"expected {want_refusal!r}, refusal was {got!r}"

    latency = _await_sets(r53, zone_id, control_id, _expected(svc_name, ns_name, control_id, _CONTROL_IP))

    leaked = _absent_for(lambda: _sets_for(r53, zone_id, refused_id), latency)
    assert leaked == [], f"a refused registration must write no record set, the zone holds {leaked!r}"
    listed = sorted(i["Id"] for i in sd.list_instances(ServiceId=svc_id)["Instances"])
    assert refused_id not in listed, "the refused instance must not be listed by ListInstances"

    fixed_op = sd.register_instance(
        ServiceId=svc_id,
        InstanceId=refused_id,
        Attributes={"AWS_INSTANCE_IPV4": _REFUSED_IP, "AWS_INSTANCE_PORT": _PORT},
    )["OperationId"]
    assert _done(sd, fixed_op)["Status"] == "SUCCESS", "the same id with a port must register"
    _await_sets(r53, zone_id, refused_id, _expected(svc_name, ns_name, refused_id, _REFUSED_IP))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
