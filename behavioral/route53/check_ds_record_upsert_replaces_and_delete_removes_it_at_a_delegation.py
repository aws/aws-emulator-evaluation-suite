"""ds-record-upsert-replaces-and-delete-removes-it-at-a-delegation."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ds-record-upsert-replaces-and-delete-removes-it-at-a-delegation"
GROUP = "resource-record-sets"
SERVICES = ["route53"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_zone(r53, zone_id, apex):
    """Delete every record but the apex SOA and NS, then the zone itself."""
    doomed = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == f"{apex}." and rrset["Type"] in ("SOA", "NS"):
                continue
            doomed.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the change to be refused, but it was accepted: {result!r}")


def _records_at(r53, zone_id, name, rtype):
    """The values of the ``rtype`` record set named ``name``, or None when there is none."""
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType=rtype, MaxItems="1")
    for rrset in page["ResourceRecordSets"]:
        if rrset["Name"] == f"{name}." and rrset["Type"] == rtype:
            return sorted(r["Value"] for r in rrset["ResourceRecords"])
    return None


def _until(read, want, what, budget_s=60.0):
    """Poll ``read()`` until it equals ``want``; raise naming the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: wanted {want!r}, last read {got!r}")
        time.sleep(1.0)


def _change(r53, zone_id, action, rrset):
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": action, "ResourceRecordSet": rrset}]})


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A DS record at a delegated name is inserted by UPSERT, replaced by a second UPSERT and
    removed by DELETE, leaving the delegation's NS record in place; a repeated DELETE is refused.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-dsrr-").lower().replace("_", "-")
    apex = f"{label}.example.test"
    zone = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-dsrr-ref-"),
        HostedZoneConfig={"Comment": "sim2real ds record lifecycle", "PrivateZone": False})
    zone_id = zone["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[0-9A-Z]{1,31}", zone["HostedZone"]["Id"]), (
        f"CreateHostedZone must return an Id of the form /hostedzone/Z..., got {zone['HostedZone']['Id']!r}")
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    child = f"secure.{apex}"
    servers = [f"ns1.{label}.example.net", f"ns2.{label}.example.net"]
    _change(r53, zone_id, "CREATE", {
        "Name": child, "Type": "NS", "TTL": 300,
        "ResourceRecords": [{"Value": s} for s in servers]})

    first = f"20326 13 2 {hashlib.sha256(b'first signing key').hexdigest().upper()}"
    second = f"38696 13 2 {hashlib.sha256(b'second signing key').hexdigest().upper()}"
    ds = {"Name": child, "Type": "DS", "TTL": 300}

    _change(r53, zone_id, "UPSERT", {**ds, "ResourceRecords": [{"Value": first}]})
    _until(lambda: _records_at(r53, zone_id, child, "DS"), [first],
           "the DS record set inserted by UPSERT")

    _change(r53, zone_id, "UPSERT", {**ds, "ResourceRecords": [{"Value": second}]})
    _until(lambda: _records_at(r53, zone_id, child, "DS"), [second],
           "the DS record set after a second UPSERT replaces its value")

    _change(r53, zone_id, "DELETE", {**ds, "ResourceRecords": [{"Value": second}]})
    _until(lambda: _records_at(r53, zone_id, child, "DS"), None,
           "the DS record set after DELETE")
    ns_left = _records_at(r53, zone_id, child, "NS")
    assert ns_left == sorted(f"{s}" for s in servers), (
        f"deleting the DS record must leave the delegation's NS values {sorted(servers)!r}, "
        f"got {ns_left!r}")

    code, message = _refusal(
        lambda: _change(r53, zone_id, "DELETE", {**ds, "ResourceRecords": [{"Value": second}]}))
    assert (code, message) == ("InvalidChangeBatch", (
        f"[Tried to delete resource record set [name='{child}.', type='DS'] but it was not found]"
    )), f"deleting the already deleted DS record set gave {(code, message)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
