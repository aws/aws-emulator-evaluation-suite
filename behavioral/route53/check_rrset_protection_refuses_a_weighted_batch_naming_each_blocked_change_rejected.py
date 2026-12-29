"""rrset-protection-refuses-a-weighted-batch-naming-each-blocked-change-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protection-refuses-a-weighted-batch-naming-each-blocked-change-rejected"
GROUP = "record-protection"
SERVICES = ["route53"]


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


def _refused(fn):
    """(code, message) of the error ``fn`` raises; an accepted call raises naming its response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {result!r}")


def _apply(r53, zone_id: str, changes: list) -> None:
    """ChangeResourceRecordSets, retrying PriorRequestNotComplete only, at most six tries."""
    for attempt in range(6):
        try:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PriorRequestNotComplete" or attempt == 5:
                raise
            time.sleep(1.0 * (2**attempt))


def _all_sets(r53, zone_id: str) -> list:
    out, kwargs = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_sets(**kwargs)
        out.extend(page["ResourceRecordSets"])
        if not page.get("IsTruncated"):
            return out
        kwargs.update(StartRecordName=page["NextRecordName"], StartRecordType=page["NextRecordType"])
        if page.get("NextRecordIdentifier"):
            kwargs["StartRecordIdentifier"] = page["NextRecordIdentifier"]


def _unprotect_and_delete(r53, zone_id: str) -> None:
    """Lift every protection, delete every added record set, then the zone."""
    keys, kwargs = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_set_protections(**kwargs)
        keys.extend({"RecordName": p["RecordName"], "RecordType": p["RecordType"]}
                    for p in page["ResourceRecordSetProtections"])
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    if keys:
        r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys)
    added = [s for s in _all_sets(r53, zone_id) if s["Type"] not in ("NS", "SOA")]
    if added:
        _apply(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": s} for s in added])
    r53.delete_hosted_zone(Id=zone_id)


def _snapshot(r53, zone_id: str) -> dict:
    """{(name, type, set id): (weight, values)} for every added record set."""
    return {
        (s["Name"], s["Type"], s.get("SetIdentifier")): (s.get("Weight"), sorted(r["Value"] for r in s["ResourceRecords"]))
        for s in _all_sets(r53, zone_id)
        if s["Type"] not in ("NS", "SOA")
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A protection on a weighted name and type refuses a batch touching two of its set identifiers as
    a whole, naming each blocked change with its set identifier, and applies none of the batch.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-rpw-').lower().replace('_', '-')}.example.net."
    zone = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _unprotect_and_delete(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone["HostedZone"]["Id"]), f"zone id shape: {zone['HostedZone']['Id']!r}"

    pool = f"pool.{apex}"
    side = f"side.{apex}"

    def weighted(ident: str, weight: int, ip: str) -> dict:
        return {"Name": pool, "Type": "A", "SetIdentifier": ident, "Weight": weight, "TTL": 60,
                "ResourceRecords": [{"Value": ip}]}

    blue, green = weighted("blue", 1, "192.0.2.31"), weighted("green", 1, "192.0.2.32")
    side_set = {"Name": side, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": '"side"'}]}
    _apply(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": blue},
                          {"Action": "CREATE", "ResourceRecordSet": green}])
    before = _snapshot(r53, zone_id)
    assert before == {
        (pool, "A", "blue"): (1, ["192.0.2.31"]),
        (pool, "A", "green"): (1, ["192.0.2.32"]),
    }, f"record sets before the protection: {before!r}"

    r53.create_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=[{"RecordName": pool, "RecordType": "A"}]
    )

    batch = [
        {"Action": "CREATE", "ResourceRecordSet": side_set},
        {"Action": "UPSERT", "ResourceRecordSet": weighted("blue", 5, "192.0.2.31")},
        {"Action": "DELETE", "ResourceRecordSet": green},
    ]
    got = _refused(lambda: _apply(r53, zone_id, batch))

    def blocked(ident: str) -> str:
        return (
            f"RRSet with DNS name {pool}, type A, SetIdentifier {ident} is protected and cannot be changed. "
            "Call DeleteResourceRecordSetProtections for this record set before changing it."
        )

    assert got == ("InvalidChangeBatch", f"[{blocked('blue')}, {blocked('green')}]"), (
        f"batch touching two protected weighted sets: {got!r}"
    )
    after_refusal = _snapshot(r53, zone_id)
    assert after_refusal == before, f"the refused batch changed the zone: {after_refusal!r}"

    # The unprotected change of the refused batch goes through on its own.
    _apply(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": side_set}])
    alone = _snapshot(r53, zone_id)
    assert alone.get((side, "TXT", None)) == (None, ['"side"']), f"zone after the lone CREATE: {alone!r}"

    r53.delete_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=[{"RecordName": pool, "RecordType": "A"}]
    )
    _apply(r53, zone_id, batch[1:])
    final = _snapshot(r53, zone_id)
    assert final == {
        (pool, "A", "blue"): (5, ["192.0.2.31"]),
        (side, "TXT", None): (None, ['"side"']),
    }, f"zone after the same changes with the protection lifted: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
