"""dns-service-name-differing-only-by-case-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dns-service-name-differing-only-by-case-rejected"
GROUP = "dns-records"
SERVICES = ["route53", "servicediscovery"]

_LABEL = "sim2real-xsvc-casename"
_IPV4 = "192.0.2.55"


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


def _refusal(call):
    """The (code, message) ``call`` is refused with; an unexpected success raises with its result."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _names(sd, ns_id):
    out = []
    for page in sd.get_paginator("list_services").paginate(
        Filters=[{"Name": "NAMESPACE_ID", "Values": [ns_id], "Condition": "EQ"}]
    ):
        out += [s["Name"] for s in page["Services"]]
    return sorted(out)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """In a DNS namespace a service whose name differs from an existing one only by case is refused,
    since Route 53 would give both one DNS name; an API-only namespace accepts the same pair.

    Reference: https://docs.aws.amazon.com/cloud-map/latest/dg/creating-services.html
    """
    sd, r53 = ctx.client("servicediscovery"), ctx.client("route53")
    zone, ns_id, zone_id = _public_namespace(ctx, sd, r53, "sim2real-xsvc-case-")

    first = sd.create_service(
        Name="billing", NamespaceId=ns_id, DnsConfig={"DnsRecords": [{"Type": "A", "TTL": 60}]},
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Service"]
    ctx.on_cleanup(lambda sid=first["Id"]: _remove_service(sd, sid))

    refused = _refusal(lambda: sd.create_service(
        Name="Billing", NamespaceId=ns_id, DnsConfig={"DnsRecords": [{"Type": "A", "TTL": 60}]},
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    ))
    assert refused == ("ServiceAlreadyExists", "Service with the same case-insensitive name already exists."), f"the case-only twin got {refused!r}"
    listed = _until(lambda: _names(sd, ns_id), lambda n: "billing" in n, within_s=60,
                    waiting_for="the first service in the namespace listing")
    assert listed == ["billing"], f"the refused twin must not exist; the namespace lists {listed!r}"

    _register(sd, first["Id"], "unit-1", {"AWS_INSTANCE_IPV4": _IPV4})
    published = _until(lambda: _zone_records(r53, zone_id), lambda recs: len(recs) == 1, within_s=120,
                       waiting_for="the one record set of the surviving service")
    rr = published[0]
    assert (rr["Name"].lower(), rr["Type"], rr["ResourceRecords"]) == (
        f"billing.{zone}.", "A", [{"Value": _IPV4}]
    ), f"the zone's only service record set is {rr!r}"

    api_op = sd.create_http_namespace(
        Name=ctx.unique_name("sim2real-xsvc-case-api-"), Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["OperationId"]
    ctx.on_cleanup(lambda: _remove_namespace(sd, api_op))
    api_done = _finished(sd, api_op)
    assert api_done["Status"] == "SUCCESS", f"HTTP namespace create ended {api_done['Status']!r}"
    api_ns = api_done["Targets"]["NAMESPACE"]
    for name in ("billing", "Billing"):
        made = sd.create_service(Name=name, NamespaceId=api_ns, Tags=[{"Key": "sim2real", "Value": _LABEL}])
        ctx.on_cleanup(lambda sid=made["Service"]["Id"]: _remove_service(sd, sid))
    _until(lambda: _names(sd, api_ns), lambda n: n == ["Billing", "billing"], within_s=60,
           waiting_for="both case variants in the API-only namespace")

    _remove_service(sd, first["Id"])
    again = sd.create_service(
        Name="Billing", NamespaceId=ns_id, DnsConfig={"DnsRecords": [{"Type": "A", "TTL": 60}]},
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Service"]
    ctx.on_cleanup(lambda sid=again["Id"]: _remove_service(sd, sid))
    assert again["Name"] == "Billing", (
        f"once the first service is gone the twin name is accepted as a new service, got {again.get('Name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
