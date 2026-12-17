"""ns-occlusion-guardrail-rejects-a-record-below-a-delegation-but-admits-its-ds-and-glue."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ns-occlusion-guardrail-rejects-a-record-below-a-delegation-but-admits-its-ds-and-glue"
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


def _empty_and_delete(r53, zone_id, apex):
    """Remove all records but the apex SOA and NS in one batch, then delete the zone."""
    batch = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if not (rrset["Name"] == f"{apex}." and rrset["Type"] in ("SOA", "NS")):
                batch.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if batch:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": batch})
    r53.delete_hosted_zone(Id=zone_id)


def _refused(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the change was accepted although it should be refused: {result!r}")


def _inventory(r53, zone_id):
    """``{(name, type): sorted values}`` over every record set in the zone."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            out[(rrset["Name"], rrset["Type"])] = sorted(
                r["Value"] for r in rrset.get("ResourceRecords", []))
    return out


def _wait_for(read, done, what, budget_s=60.0):
    """Read until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(1.0)


def _create(r53, zone_id, name, rtype, *values):
    return r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [{
        "Action": "CREATE", "ResourceRecordSet": {
            "Name": name, "Type": rtype, "TTL": 120,
            "ResourceRecords": [{"Value": v} for v in values]}}]})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the occlusion guardrail on, a record below a delegated subdomain is refused and not
    stored, while the DS record at the delegated name and a glue A record for one of the
    delegation's own name servers are accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-glue-").lower().replace("_", "-")
    apex = f"{label}.example.test"
    zone = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-glue-ref-"),
        HostedZoneConfig={"Comment": "sim2real delegation exceptions", "PrivateZone": False},
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}])
    zone_id = zone["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(r53, zone_id, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[0-9A-Z]{1,31}", zone["HostedZone"]["Id"]), (
        f"CreateHostedZone must return an Id of the form /hostedzone/Z..., got {zone['HostedZone']['Id']!r}")
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    cut = f"lab.{apex}"
    inner_ns = f"ns1.{cut}"
    outer_ns = f"ns2.{label}.example.org"
    _create(r53, zone_id, cut, "NS", inner_ns, outer_ns)

    _create(r53, zone_id, inner_ns, "A", "198.51.100.53")
    digest = hashlib.sha256(f"{cut} key".encode()).hexdigest().upper()
    _create(r53, zone_id, cut, "DS", f"4242 13 2 {digest}")

    hidden = f"api.{cut}"
    code, message = _refused(lambda: _create(r53, zone_id, hidden, "A", "198.51.100.80"))
    assert (code, message) == ("InvalidChangeBatch", (
        f"[RRSet with DNS name {hidden}., type A. NS_OCCLUSION_CHECK: The A record '{hidden}.' "
        f"cannot be created because it would be occluded by the NS delegation at '{cut}.'. "
        "Records below an NS delegation are served by the delegated nameservers, not this hosted "
        "zone. Create the records in the child zone or remove the parent NS in the same batch "
        "if safe.]"
    )), (
        f"a record below the delegation was answered {(code, message)!r}")

    held = _wait_for(lambda: _inventory(r53, zone_id),
                     lambda v: (f"{cut}.", "DS") in v and (f"{inner_ns}.", "A") in v,
                     "the DS and glue records at the delegation")
    assert held[(f"{inner_ns}.", "A")] == ["198.51.100.53"], (
        f"the glue record must hold its address, got {held[(f'{inner_ns}.', 'A')]!r}")
    assert held[(f"{cut}.", "DS")] == [f"4242 13 2 {digest}"], (
        f"the DS record must hold its digest, got {held[(f'{cut}.', 'DS')]!r}")
    assert (f"{hidden}.", "A") not in held, (
        f"the refused record must not be stored; the zone holds {sorted(held)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
