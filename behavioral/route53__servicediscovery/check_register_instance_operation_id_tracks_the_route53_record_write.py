"""register-instance-operation-id-tracks-the-route53-record-write."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-instance-operation-id-tracks-the-route53-record-write"
GROUP = "cloud-map-dns"
SERVICES = ["route53", "servicediscovery"]

_TAG = [{"Key": "sim2real", "Value": "register-instance-operation-id"}]
_FIRST_IP = "192.0.2.41"
_SECOND_IP = "192.0.2.42"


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


def _settle(sd, operation_id: str, budget_s: float = 240.0) -> dict:
    """GetOperation until the operation leaves SUBMITTED/PENDING; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        op = sd.get_operation(OperationId=operation_id)["Operation"]
        if op["Status"] in ("SUCCESS", "FAIL"):
            return op
        if time.monotonic() > deadline:
            raise AssertionError(f"operation still {op['Status']!r} after {budget_s}s")
        time.sleep(2)


def _drop_namespace(sd, ns_id: str) -> None:
    op_id = sd.delete_namespace(Id=ns_id)["OperationId"]
    op = _settle(sd, op_id)
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"namespace delete ended {op['Status']!r}: {op.get('ErrorCode')!r}")


def _drop_instance(sd, svc_id: str, instance_id: str) -> None:
    op_id = sd.deregister_instance(ServiceId=svc_id, InstanceId=instance_id)["OperationId"]
    op = _settle(sd, op_id)
    if op["Status"] != "SUCCESS":
        raise AssertionError(f"deregistration ended {op['Status']!r}: {op.get('ErrorCode')!r}")


def _a_sets(r53, zone_id: str, fqdn: str) -> dict:
    """{SetIdentifier: (TTL, MultiValueAnswer, [values])} for the A record sets named ``fqdn``."""
    found = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == fqdn and rrset["Type"] == "A":
                found[rrset.get("SetIdentifier")] = (
                    rrset.get("TTL"),
                    rrset.get("MultiValueAnswer"),
                    sorted(r["Value"] for r in rrset.get("ResourceRecords", [])),
                )
    return found


def _wait_sets(r53, zone_id: str, fqdn: str, want: dict, budget_s: float = 180.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = _a_sets(r53, zone_id, fqdn)
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"A record sets at {fqdn} expected {want!r}, last read {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegisterInstance answers only an OperationId; GetOperation on it reaches SUCCESS naming the
    instance, and the Route 53 zone then holds the instance's record. A re-register mints a new
    operation id and rewrites that same record set in place.
    """
    sd = ctx.client("servicediscovery")
    r53 = ctx.client("route53")
    ns_name = f"{ctx.unique_name('sim2real-xsvc-')}.example.test"
    svc_name = ctx.unique_name("sim2real-api-")
    instance_id = ctx.unique_name("sim2real-node-")

    ns_op_id = sd.create_public_dns_namespace(
        Name=ns_name, CreatorRequestId=ctx.unique_name("sim2real-req-"), Tags=_TAG
    )["OperationId"]
    ns_op = _settle(sd, ns_op_id)
    assert ns_op["Status"] == "SUCCESS", f"namespace creation ended {ns_op!r}"
    ns_id = ns_op["Targets"]["NAMESPACE"]
    ctx.on_cleanup(_teardown(lambda: _drop_namespace(sd, ns_id), "NamespaceNotFound"))
    zone_id = sd.get_namespace(Id=ns_id)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]

    svc_id = sd.create_service(
        Name=svc_name,
        NamespaceId=ns_id,
        DnsConfig={"RoutingPolicy": "MULTIVALUE", "DnsRecords": [{"Type": "A", "TTL": 60}]},
        Tags=_TAG,
    )["Service"]["Id"]
    ctx.on_cleanup(_teardown(lambda: sd.delete_service(Id=svc_id), "ServiceNotFound"))

    fqdn = f"{svc_name}.{ns_name}."
    first = sd.register_instance(
        ServiceId=svc_id, InstanceId=instance_id, Attributes={"AWS_INSTANCE_IPV4": _FIRST_IP}
    )
    ctx.on_cleanup(_teardown(lambda: _drop_instance(sd, svc_id, instance_id), "InstanceNotFound"))
    assert sorted(k for k in first if k != "ResponseMetadata") == ["OperationId"], (
        f"RegisterInstance must answer exactly an OperationId, got keys {sorted(first)!r}"
    )
    first_op_id = first["OperationId"]
    assert isinstance(first_op_id, str) and first_op_id, f"OperationId was {first_op_id!r}"

    op = _settle(sd, first_op_id)
    assert (op["Id"], op["Type"], op["Status"]) == (first_op_id, "REGISTER_INSTANCE", "SUCCESS"), (
        f"the returned operation id must resolve to a successful REGISTER_INSTANCE, got "
        f"{(op['Id'] == first_op_id, op['Type'], op['Status'])!r}"
    )
    assert op["Targets"].get("INSTANCE") == instance_id, (
        f"the operation must target instance {instance_id!r}, got {op['Targets'].get('INSTANCE')!r}"
    )
    assert op["Targets"].get("SERVICE") == svc_id, "the operation must target the service it registered into"

    _wait_sets(r53, zone_id, fqdn, {instance_id: (60, True, [_FIRST_IP])})

    second_op_id = sd.register_instance(
        ServiceId=svc_id, InstanceId=instance_id, Attributes={"AWS_INSTANCE_IPV4": _SECOND_IP}
    )["OperationId"]
    assert second_op_id != first_op_id, "a second RegisterInstance must mint a new operation id"
    second = _settle(sd, second_op_id)
    assert (second["Type"], second["Status"]) == ("REGISTER_INSTANCE", "SUCCESS"), (
        f"the re-register operation ended {(second['Type'], second['Status'])!r}"
    )
    _wait_sets(r53, zone_id, fqdn, {instance_id: (60, True, [_SECOND_IP])})

    again = sd.get_operation(OperationId=first_op_id)["Operation"]
    assert (again["Type"], again["Status"], again["Targets"].get("INSTANCE")) == (
        "REGISTER_INSTANCE", "SUCCESS", instance_id
    ), f"the first operation must still read as it finished, got {(again['Type'], again['Status'])!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
