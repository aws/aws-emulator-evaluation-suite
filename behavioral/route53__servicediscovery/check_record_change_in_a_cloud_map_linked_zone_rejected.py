"""record-change-in-a-cloud-map-linked-zone-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "record-change-in-a-cloud-map-linked-zone-rejected"
GROUP = "linked-zone"
SERVICES = ["route53", "servicediscovery"]

_LABEL = "sim2real-xsvc-linked"
_ADDR = "203.0.113.71"
_NOTE = '"owned-by-the-caller"'


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _drop_plain_zone(r53, zone_id):
    """Remove every record but the apex NS and SOA, then the zone itself."""
    doomed = [
        rr
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
        if rr["Type"] not in ("NS", "SOA")
    ]
    if doomed:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr} for rr in doomed]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _drop_stray_note(r53, zone_id, name):
    """Delete the TXT record ``name`` from the zone if a change ever put it there."""
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rr in page["ResourceRecordSets"]:
            if rr["Name"] == name and rr["Type"] == "TXT":
                r53.change_resource_record_sets(
                    HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr}]}
                )


def _txt_upsert(name):
    return {
        "Changes": [
            {
                "Action": "UPSERT",
                "ResourceRecordSet": {"Name": name, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": _NOTE}]},
            }
        ]
    }


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the change was expected to be refused but was accepted: {result!r}")


def _txt_names(r53, zone_id):
    return sorted(
        rr["Name"]
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
        if rr["Type"] == "TXT"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Route 53 refuses a record change in the hosted zone Cloud Map created for a DNS namespace,
    while the same change in an ordinary zone is applied; the linked zone keeps Cloud Map's records.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_LinkedService.html
    """
    sd, r53 = ctx.client("servicediscovery"), ctx.client("route53")
    stem = ctx.unique_name(_LABEL).lower().replace("_", "-")
    ns_name = f"{stem}-ns.example.test"
    plain_name = f"{stem}-own.example.test"

    op_id = sd.create_public_dns_namespace(
        Name=ns_name,
        CreatorRequestId=ctx.unique_name("sim2real-req-"),
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["OperationId"]
    ctx.on_cleanup(lambda: _remove_namespace(sd, op_id))
    op = _finished(sd, op_id)
    assert op["Status"] == "SUCCESS", f"creating namespace {ns_name!r} ended {op['Status']!r}: {op.get('ErrorMessage')!r}"
    ns_id = op["Targets"]["NAMESPACE"]
    assert re.fullmatch(r"ns-[a-z0-9]+", ns_id), f"the namespace id {ns_id!r} is not of the form ns-<id>"

    service_id = sd.create_service(
        Name="web",
        NamespaceId=ns_id,
        DnsConfig={"DnsRecords": [{"Type": "A", "TTL": 30}]},
        Tags=[{"Key": "sim2real", "Value": _LABEL}],
    )["Service"]["Id"]
    ctx.on_cleanup(lambda: _remove_service(sd, service_id))
    reg = _finished(
        sd, sd.register_instance(ServiceId=service_id, InstanceId="node-1", Attributes={"AWS_INSTANCE_IPV4": _ADDR})[
            "OperationId"
        ]
    )
    assert reg["Status"] == "SUCCESS", f"registering node-1 ended {reg['Status']!r}: {reg.get('ErrorMessage')!r}"

    linked_id = sd.get_namespace(Id=ns_id)["Namespace"]["Properties"]["DnsProperties"]["HostedZoneId"]
    assert re.fullmatch(r"Z[A-Z0-9]+", linked_id), f"the namespace's hosted zone id {linked_id!r} is not a Route 53 zone id"
    linked = r53.get_hosted_zone(Id=linked_id)["HostedZone"]
    assert linked.get("LinkedService", {}).get("ServicePrincipal") == "servicediscovery.amazonaws.com", (
        f"the namespace's zone LinkedService is {linked.get('LinkedService')!r}, expected the Cloud Map principal"
    )

    # Legal neighbour: the identical change in a zone the caller created itself is applied.
    plain_id = r53.create_hosted_zone(
        Name=plain_name,
        CallerReference=ctx.unique_name("sim2real-ref-"),
        HostedZoneConfig={"Comment": "ordinary zone", "PrivateZone": False},
    )["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _drop_plain_zone(r53, plain_id), "NoSuchHostedZone"))
    r53.change_resource_record_sets(HostedZoneId=plain_id, ChangeBatch=_txt_upsert(f"note.{plain_name}"))
    applied = _txt_names(r53, plain_id)
    assert applied == [f"note.{plain_name}."], f"the ordinary zone's TXT records are {applied!r}"

    a_name = f"web.{ns_name}."
    _until(
        lambda: r53.list_resource_record_sets(
            HostedZoneId=linked_id, StartRecordName=a_name, StartRecordType="A", MaxItems="1"
        )["ResourceRecordSets"],
        lambda rrs: bool(rrs) and rrs[0]["Name"] == a_name,
        what=f"Cloud Map writing {a_name} into its zone",
    )

    # Should the change be accepted, the stray record must go before Cloud Map deletes its zone.
    ctx.on_cleanup(lambda: _drop_stray_note(r53, linked_id, f"note.{ns_name}."))
    got = _refusal(
        lambda: r53.change_resource_record_sets(HostedZoneId=linked_id, ChangeBatch=_txt_upsert(f"note.{ns_name}"))
    )
    ns_arn = sd.get_namespace(Id=ns_id)["Namespace"]["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:servicediscovery:{re.escape(ctx.region)}:{ctx.account}:namespace/{re.escape(ns_id)}", ns_arn
    ), f"the namespace ARN {ns_arn!r} does not name namespace {ns_id} in this account and Region"
    want = ("AccessDenied", f"The resource hostedzone/{linked_id} can only be managed through AWS Cloud Map ({ns_arn})")
    assert got == want, f"the linked-zone change was refused with {got!r}, expected {want!r}"

    assert _txt_names(r53, linked_id) == [], f"the linked zone gained TXT records: {_txt_names(r53, linked_id)!r}"
    still = r53.list_resource_record_sets(
        HostedZoneId=linked_id, StartRecordName=a_name, StartRecordType="A", MaxItems="1"
    )["ResourceRecordSets"]
    assert [r["Value"] for r in still[0]["ResourceRecords"]] == [_ADDR], f"Cloud Map's A record now reads {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
