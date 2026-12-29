"""change-batch-with-one-invalid-change-rejected-leaving-its-delete-and-upsert-unapplied."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-with-one-invalid-change-rejected-leaving-its-delete-and-upsert-unapplied"
GROUP = "change-batches"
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


def _all_sets(r53, zone_id: str) -> list:
    pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
    return [rr for page in pages for rr in page["ResourceRecordSets"]]


def _empty_and_delete_zone(r53, zone_id: str, apex: str) -> None:
    """Remove every record but the apex NS and SOA, then the zone itself."""
    doomed = [rr for rr in _all_sets(r53, zone_id)
              if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA"))]
    if doomed:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr} for rr in doomed]})
    r53.delete_hosted_zone(Id=zone_id)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the change batch was expected to be refused but was accepted: {got!r}")


def _snapshot(r53, zone_id: str, names: list) -> dict:
    """``{(name, type): (ttl, sorted values)}`` for the record sets at ``names``."""
    return {(rr["Name"], rr["Type"]): (rr.get("TTL"), sorted(v["Value"] for v in rr["ResourceRecords"]))
            for rr in _all_sets(r53, zone_id) if rr["Name"] in names}


def _until(read, want, what: str, budget_s: float = 60.0):
    """Read until ``read()`` equals ``want``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: expected {want!r}, last read {got!r}")
        time.sleep(2)


def _insync(r53, change_id: str, budget_s: float = 180.0) -> None:
    assert re.fullmatch(r"/change/C[0-9A-Z]{1,31}", change_id), f"change id {change_id!r}"
    _until(lambda: r53.get_change(Id=change_id)["ChangeInfo"]["Status"], "INSYNC",
           f"GetChange status of {change_id}", budget_s)


def _plain(name: str, rtype: str, ttl: int, values: list) -> dict:
    return {"Name": name, "Type": rtype, "TTL": ttl, "ResourceRecords": [{"Value": v} for v in values]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A change batch whose last change is invalid is refused whole: its valid DELETE and UPSERT are
    not applied, so the deleted set survives and the upserted one keeps its old value; the same
    batch without the invalid change is accepted and applies both under one change id.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-atom-").lower().replace("_", "-")
    apex = f"{label}.example.org."
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-atom-ref-"),
        HostedZoneConfig={"Comment": "sim2real change batch rollback", "PrivateZone": False})
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _empty_and_delete_zone(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[0-9A-Z]{1,31}", zone_id), f"hosted zone id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    _insync(r53, made["ChangeInfo"]["Id"])

    gone = f"gone.{apex}"
    moved = f"moved.{apex}"
    taken = f"taken.{apex}"
    names = [gone, moved, taken]
    seed = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": _plain(gone, "A", 300, ["192.0.2.10"])},
        {"Action": "CREATE", "ResourceRecordSet": _plain(moved, "A", 300, ["192.0.2.20"])},
        {"Action": "CREATE", "ResourceRecordSet": _plain(taken, "TXT", 300, ['"first"'])},
    ]})
    _insync(r53, seed["ChangeInfo"]["Id"])
    before = {
        (gone, "A"): (300, ["192.0.2.10"]),
        (moved, "A"): (300, ["192.0.2.20"]),
        (taken, "TXT"): (300, ['"first"']),
    }
    _until(lambda: _snapshot(r53, zone_id, names), before, "the three seeded record sets")

    valid = [
        {"Action": "DELETE", "ResourceRecordSet": _plain(gone, "A", 300, ["192.0.2.10"])},
        {"Action": "UPSERT", "ResourceRecordSet": _plain(moved, "A", 60, ["192.0.2.21"])},
    ]
    invalid = {"Action": "CREATE", "ResourceRecordSet": _plain(taken, "TXT", 300, ['"second"'])}
    code, msg = _refusal(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": valid + [invalid]}))
    expected = f"[Tried to create resource record set [name='{taken}', type='TXT'] but it already exists]"
    assert (code, msg) == ("InvalidChangeBatch", expected), (
        f"a batch whose CREATE names an existing set gave {(code, msg)!r}, expected {expected!r}")

    after_refusal = _snapshot(r53, zone_id, names)
    assert after_refusal == before, (
        f"the refused batch must leave every set as it was, {before!r}; read {after_refusal!r}")

    accepted = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": valid})
    change_id = accepted["ChangeInfo"]["Id"]
    assert re.fullmatch(r"/change/C[0-9A-Z]{1,31}", change_id), f"change id {change_id!r}"
    _insync(r53, change_id)
    want = {(moved, "A"): (60, ["192.0.2.21"]), (taken, "TXT"): (300, ['"first"'])}
    got = _until(lambda: _snapshot(r53, zone_id, names), want,
                 "the batch without its invalid change applying the DELETE and the UPSERT")
    assert (gone, "A") not in got, f"the accepted DELETE left {gone} in place: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
