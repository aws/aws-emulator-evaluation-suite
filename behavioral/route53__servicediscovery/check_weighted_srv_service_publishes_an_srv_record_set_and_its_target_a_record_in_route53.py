"""weighted-srv-service-publishes-an-srv-record-set-and-its-target-a-record-in-route53."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "weighted-srv-service-publishes-an-srv-record-set-and-its-target-a-record-in-route53"
GROUP = "dns-records"
SERVICES = ["route53", "servicediscovery"]

_LABEL = "sim2real-xsvc-srvrecords"
_TTL = 120
_PORT = 8443
_INSTANCE = "worker-7"
_IPV4 = "203.0.113.70"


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateService returns the full Service for a WEIGHTED SRV service, and a registered instance
    becomes weight-1 record sets: SRV "1 1 <port> <instance>.<service>.<namespace>" and that target's A.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/dg/services-route53.html
    """
    sd, r53 = ctx.client("servicediscovery"), ctx.client("route53")
    zone, ns_id, zone_id = _public_namespace(ctx, sd, r53, "sim2real-xsvc-srv-")
    ns_arn = sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]
    partition = ns_arn.split(":")[1]

    request_id = ctx.unique_name("svc-req-")
    dns_config = {"RoutingPolicy": "WEIGHTED", "DnsRecords": [{"Type": "SRV", "TTL": _TTL}]}
    svc = sd.create_service(
        Name="jobs", NamespaceId=ns_id, CreatorRequestId=request_id, DnsConfig=dns_config,
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Service"]
    ctx.on_cleanup(lambda sid=svc["Id"]: _remove_service(sd, sid))

    assert svc["Name"] == "jobs" and svc["NamespaceId"] == ns_id, (
        f"the Service names {svc.get('Name')!r} in namespace {svc.get('NamespaceId')!r}"
    )
    assert svc["Arn"] == f"arn:{partition}:servicediscovery:{ctx.region}:{ctx.account}:service/{svc['Id']}", (
        f"the Service ARN does not name its own id in this account and Region: shape {svc['Arn'].split(':')[:5]!r}"
    )
    assert svc.get("CreatorRequestId") == request_id, "CreatorRequestId is echoed as sent"
    assert isinstance(svc.get("CreateDate"), datetime.datetime), f"CreateDate is {svc.get('CreateDate')!r}"
    assert svc["DnsConfig"] == {**dns_config, "NamespaceId": ns_id}, f"DnsConfig echoed as {svc['DnsConfig']!r}"
    read = sd.get_service(Id=svc["Id"])["Service"]
    assert {k: read.get(k) for k in ("Id", "Arn", "CreateDate", "DnsConfig")} == {
        k: svc[k] for k in ("Id", "Arn", "CreateDate", "DnsConfig")
    }, f"GetService disagrees with CreateService: {read!r}"

    _register(sd, svc["Id"], _INSTANCE, {"AWS_INSTANCE_IPV4": _IPV4, "AWS_INSTANCE_PORT": str(_PORT)})

    target = f"{_INSTANCE}.jobs.{zone}."
    want = sorted([
        (f"jobs.{zone}.", "SRV", _INSTANCE, 1, _TTL, (f"1 1 {_PORT} {target}",)),
        (target, "A", _INSTANCE, 1, _TTL, (_IPV4,)),
    ])

    def shapes():
        return sorted(
            (rr["Name"].lower(), rr["Type"], rr.get("SetIdentifier"), rr.get("Weight"), rr.get("TTL"),
             tuple(v["Value"].lower() for v in rr.get("ResourceRecords", [])))
            for rr in _zone_records(r53, zone_id)
        )

    _until(shapes, lambda s: s == want, within_s=120, waiting_for="the SRV record set and its target A record")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
