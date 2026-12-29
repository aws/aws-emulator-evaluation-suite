"""alias-record-delete-with-a-different-evaluate-target-health-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-record-delete-with-a-different-evaluate-target-health-rejected"
GROUP = "record-delete-match"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _records(r53, zone_id: str, apex: str) -> dict:
    """The zone's own record sets keyed by (name, type), apex NS and SOA left out."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"):
                continue
            out[(rrset["Name"], rrset["Type"])] = rrset
    return out


def _tear_zone(r53, zone_id: str, apex: str) -> None:
    held = _records(r53, zone_id, apex)
    # the alias goes before the record it points at
    for rrsets in ([s for s in held.values() if "AliasTarget" in s],
                   [s for s in held.values() if "AliasTarget" not in s]):
        if rrsets:
            r53.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in rrsets]},
            )
    r53.delete_hosted_zone(Id=zone_id)


def _no(call) -> tuple:
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the change was accepted: {answer.get('ChangeInfo')!r}")


def _settled(ctx, r53, zone_id: str, apex: str, keys: set) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 60.0)))
    while True:
        held = _records(r53, zone_id, apex)
        if set(held) == keys:
            return held
        if time.monotonic() > deadline:
            raise AssertionError(f"zone records {sorted(held)!r}, expected {sorted(keys)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting an alias record needs its stored EvaluateTargetHealth: a DELETE that flips it is
    refused and the alias stays; the DELETE with the stored alias target removes it.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name().lower()}.example.net."
    origin = f"origin.{apex}"
    front = f"front.{apex}"

    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "alias delete match"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _tear_zone(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", zone_id), f"CreateHostedZone returned the zone id {zone_id!r}"
    short_zone = zone_id.split("/")[-1]

    def alias(evaluate: bool) -> dict:
        return {
            "Name": front,
            "Type": "A",
            "AliasTarget": {"HostedZoneId": short_zone, "DNSName": origin, "EvaluateTargetHealth": evaluate},
        }

    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": {
            "Name": origin, "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "198.51.100.81"}]}}]},
    )
    r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": alias(False)}]}
    )
    both = {(origin, "A"), (front, "A")}
    held = _settled(ctx, r53, zone_id, apex, both)
    assert held[(front, "A")]["AliasTarget"]["EvaluateTargetHealth"] is False, f"alias {held[(front, 'A')]!r}"

    got = _no(
        lambda: r53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": alias(True)}]}
        )
    )
    expected = (
        "InvalidChangeBatch",
        f"[Tried to delete resource record set [name='{front}', type='A'] "
        "but the values provided do not match the current values]",
    )
    assert got == expected, f"a DELETE with EvaluateTargetHealth true gave {got!r}, expected {expected!r}"
    kept = _records(r53, zone_id, apex)
    assert set(kept) == both, f"after the refused DELETE the zone holds {sorted(kept)!r}"
    assert kept[(front, "A")]["AliasTarget"]["EvaluateTargetHealth"] is False, f"alias {kept[(front, 'A')]!r}"

    r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": alias(False)}]}
    )
    rest = _settled(ctx, r53, zone_id, apex, {(origin, "A")})
    assert rest[(origin, "A")]["ResourceRecords"] == [{"Value": "198.51.100.81"}], f"origin {rest!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
