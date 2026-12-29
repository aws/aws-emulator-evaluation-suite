"""apex-soa-protection-refuses-an-identical-upsert-that-a-protected-txt-record-admits."""
from __future__ import annotations

import copy
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apex-soa-protection-refuses-an-identical-upsert-that-a-protected-txt-record-admits"
GROUP = "record-protection"
SERVICES = ["route53"]

_NOTE = "Apex records of this zone; change them only after review."


def _shaped(value, pattern, what):
    """``value`` once it matches ``pattern`` whole; a malformed identifier fails here."""
    assert re.fullmatch(pattern, value or ""), f"{what} {value!r} does not match {pattern}"
    return value


def _change_id(info):
    """The change id of a ChangeInfo, checked for its ``/change/C...`` shape."""
    return _shaped(info["Id"], r"/change/C[A-Z0-9]+", "change id")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_vpc(ec2, vpc_id):
    """Delete the VPC, waiting out a zone association that is still being released."""
    delay = 2.0
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 15.0)


def _refused(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the change to be refused, but it was accepted: {result!r}")


def _apex_sets(r53, zone_id, apex):
    """The zone's apex SOA and NS record sets, keyed by type."""
    found = {}
    pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
    for page in pages:
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == apex and rrset["Type"] in ("SOA", "NS"):
                found[rrset["Type"]] = rrset
    return found


def _note(r53, zone_id, name):
    """The TXT record set at ``name``, or None."""
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType="TXT", MaxItems="1"
    )
    sets = [r for r in page["ResourceRecordSets"] if r["Name"] == name and r["Type"] == "TXT"]
    return sets[0] if sets else None


def _protected(r53, zone_id):
    """``{(name, type)}`` of every protection the zone holds."""
    held, token = set(), None
    while True:
        kwargs = {"HostedZoneId": zone_id}
        if token:
            kwargs["NextToken"] = token
        page = r53.list_resource_record_set_protections(**kwargs)
        held |= {(p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"]}
        token = page.get("NextToken")
        if not token:
            return held


def _protected_until(r53, zone_id, want):
    """Poll the zone's protections until they equal ``want``; return the last read."""
    held = set()
    for _ in range(10):
        held = _protected(r53, zone_id)
        if held == want:
            break
        time.sleep(1.0)
    return held


def _drop_protections(r53, zone_id):
    """Delete whichever protections the zone still holds, so the zone itself can go."""
    held = _protected(r53, zone_id)
    if held:
        r53.delete_resource_record_set_protections(
            HostedZoneId=zone_id,
            Protections=[{"RecordName": n, "RecordType": t} for n, t in sorted(held)],
        )


def _upsert(r53, zone_id, rrset):
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": rrset}]},
    )["ChangeInfo"]


def _settle(ctx, r53, change_id):
    """Poll GetChange until the change reads INSYNC; raise at the deadline."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        status = r53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"change {change_id!r} still reads {status!r} after {cap:.0f}s")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A protected TXT record admits an UPSERT identical to it, but the protected apex SOA refuses even
    an identical one with InvalidChangeBatch, as do changed SOA and NS values, leaving the apex as it
    was; dropping only the SOA protection admits the SOA change while NS stays refused.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    r53 = ctx.client("route53")
    ec2 = ctx.client("ec2")
    apex = ctx.unique_name("sim2real-apexguard-").lower().replace("_", "-") + ".example.com."

    vpc_id = ec2.create_vpc(
        CidrBlock="10.88.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-apexguard-vpc-")},
            {"Key": "sim2real", "Value": CHECK},
        ]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: _drop_vpc(ec2, v), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]+", "VPC id")

    # A private zone: Route 53 reserves the example names for public zones.
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real apex protections", "PrivateZone": True},
        VPC={"VPCRegion": ctx.region, "VPCId": vpc_id},
    )
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    _shaped(zone_id, r"Z[A-Z0-9]+", "hosted zone id")
    assert zone["HostedZone"]["Name"] == apex, f"zone name {zone['HostedZone']['Name']!r}"

    note = {"Name": f"note.{apex}", "Type": "TXT", "TTL": 300,
            "ResourceRecords": [{"Value": '"kept as written"'}]}
    made = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": note}]},
    )["ChangeInfo"]
    ctx.on_cleanup(_teardown(lambda z=zone_id, r=dict(note): r53.change_resource_record_sets(
        HostedZoneId=z, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": r}]},
    ), "NoSuchHostedZone"))
    _settle(ctx, r53, _change_id(made))

    before = _apex_sets(r53, zone_id, apex)
    assert set(before) == {"SOA", "NS"}, f"apex record sets of a new zone: {sorted(before)!r}"
    assert _note(r53, zone_id, note["Name"]) == note, "the TXT record does not read back as written"

    r53.create_resource_record_set_protections(
        HostedZoneId=zone_id,
        Protections=[
            {"RecordName": apex, "RecordType": "SOA", "Comment": _NOTE},
            {"RecordName": apex, "RecordType": "NS", "Comment": _NOTE},
            {"RecordName": note["Name"], "RecordType": "TXT", "Comment": _NOTE},
        ],
    )
    ctx.on_cleanup(_teardown(lambda z=zone_id: _drop_protections(r53, z), "NoSuchHostedZone"))
    tail = "Call DeleteResourceRecordSetProtections for this record set before changing it.]"
    soa_refusal = (f"[RRSet with DNS name {apex}, type SOA is protected and cannot be changed. "
                   f"Protection comment: \"{_NOTE}\". {tail}")
    ns_refusal = (f"[RRSet with DNS name {apex}, type NS is protected and cannot be changed. "
                  f"Protection comment: \"{_NOTE}\". {tail}")
    want = {(apex, "SOA"), (apex, "NS"), (note["Name"], "TXT")}
    held = _protected_until(r53, zone_id, want)
    assert held == want, f"protections held: {sorted(held)!r}"

    # An UPSERT of a protected record that modifies nothing is not a change, so it is admitted.
    same = _upsert(r53, zone_id, dict(note))
    assert same["Status"] in ("PENDING", "INSYNC"), f"identical TXT UPSERT answered {same!r}"
    _settle(ctx, r53, _change_id(same))
    assert _note(r53, zone_id, note["Name"]) == note, "the identical UPSERT altered the TXT record"

    got = _refused(lambda: _upsert(r53, zone_id, copy.deepcopy(before["SOA"])))
    assert got == ("InvalidChangeBatch", soa_refusal), f"identical SOA UPSERT gave {got!r}"

    soa_changed = copy.deepcopy(before["SOA"])
    soa_changed["TTL"] = before["SOA"]["TTL"] + 60
    ns_changed = copy.deepcopy(before["NS"])
    ns_changed["TTL"] = before["NS"]["TTL"] + 60

    got = _refused(lambda: _upsert(r53, zone_id, soa_changed))
    assert got == ("InvalidChangeBatch", soa_refusal), f"changed SOA UPSERT gave {got!r}"
    got = _refused(lambda: _upsert(r53, zone_id, ns_changed))
    assert got == ("InvalidChangeBatch", ns_refusal), f"changed NS UPSERT gave {got!r}"

    kept = _apex_sets(r53, zone_id, apex)
    assert kept == before, f"refused changes altered the apex: {kept!r} (was {before!r})"

    r53.delete_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=[{"RecordName": apex, "RecordType": "SOA"}]
    )
    held = _protected_until(r53, zone_id, want - {(apex, "SOA")})
    assert held == want - {(apex, "SOA")}, f"protections after dropping SOA: {sorted(held)!r}"

    # The identical SOA change now goes through; the NS protection still holds.
    _settle(ctx, r53, _change_id(_upsert(r53, zone_id, soa_changed)))
    got = _refused(lambda: _upsert(r53, zone_id, ns_changed))
    assert got == ("InvalidChangeBatch", ns_refusal), f"NS UPSERT after SOA drop: {got!r}"

    after = _apex_sets(r53, zone_id, apex)
    assert after["SOA"]["TTL"] == soa_changed["TTL"], (
        f"SOA TTL after the admitted change is {after['SOA']['TTL']!r}, sent {soa_changed['TTL']!r}"
    )
    assert after["SOA"]["ResourceRecords"] == before["SOA"]["ResourceRecords"], (
        f"SOA value moved: {after['SOA']['ResourceRecords']!r}"
    )
    assert after["NS"] == before["NS"], f"protected NS set changed to {after['NS']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
