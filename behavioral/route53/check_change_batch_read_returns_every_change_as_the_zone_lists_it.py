"""change-batch-read-returns-every-change-as-the-zone-lists-it."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-read-returns-every-change-as-the-zone-lists-it"
GROUP = "change-history"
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


def _zone_records(r53, zone_id: str) -> list:
    return [
        rr
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
    ]


def _wipe(r53, zone_id: str, apex: str) -> None:
    """Delete the check's records in one batch, then the zone."""
    mine = [rr for rr in _zone_records(r53, zone_id) if rr["Name"] != apex]
    if mine:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr} for rr in mine]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _key(rr: dict) -> tuple:
    return rr["Name"], rr["Type"], rr.get("SetIdentifier", "")


def _canon(rr: dict) -> dict:
    """A record set with its values in a fixed order, for comparison."""
    out = dict(rr)
    if "ResourceRecords" in out:
        out["ResourceRecords"] = sorted(out["ResourceRecords"], key=lambda v: v["Value"])
    return out


def _read_batch(ctx, r53, zone_id: str, change_id: str) -> dict:
    """GetHostedZoneChangeBatch, re-read while the batch is not yet in the history."""
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(5.0, min(180.0, left - 60.0)))
    while True:
        try:
            return r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=change_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchChange" or time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetHostedZoneChangeBatch returns every change of a batch with each record set exactly as
    ListResourceRecordSets returns it (lowercase, fully qualified names), and an UPSERT carries
    only the values it wrote.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-behav-batchread-").lower()
    apex = f"{label}.example."
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "batch read", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _wipe(r53, zone_id, apex), "NoSuchHostedZone"))
    short_zone = zone_id.rsplit("/", 1)[-1]
    assert zone_id == f"/hostedzone/{short_zone}" and short_zone.isalnum(), f"zone id {zone_id!r}"

    # Names sent in mixed case and without the trailing dot.
    host_sent = f"Web.{label.upper()}.example"
    host = f"web.{apex}"
    sent = [
        {"Name": host_sent, "Type": "A", "TTL": 300,
         "ResourceRecords": [{"Value": "192.0.2.7"}, {"Value": "192.0.2.3"}]},
        {"Name": f"Notes.{label}.example", "Type": "TXT", "TTL": 600,
         "ResourceRecords": [{"Value": '"first note"'}, {"Value": '"second note"'}]},
        {"Name": f"Blue.{label}.example", "Type": "CNAME", "TTL": 60, "SetIdentifier": "east",
         "Weight": 70, "ResourceRecords": [{"Value": f"web.{apex}"}]},
        {"Name": f"Blue.{label}.example", "Type": "CNAME", "TTL": 60, "SetIdentifier": "west",
         "Weight": 30, "ResourceRecords": [{"Value": f"web.{apex}"}]},
        {"Name": f"Short.{label}.example", "Type": "A",
         "AliasTarget": {"HostedZoneId": short_zone, "DNSName": host, "EvaluateTargetHealth": False}},
    ]
    first = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Comment": "five records", "Changes": [{"Action": "CREATE", "ResourceRecordSet": rr} for rr in sent]},
    )["ChangeInfo"]["Id"]
    assert re.fullmatch(r"/change/[A-Z0-9]+", first), f"change id {first!r}"

    read = _read_batch(ctx, r53, zone_id, first)
    listed = {_key(rr): _canon(rr) for rr in _zone_records(r53, zone_id) if rr["Name"] != apex}
    assert len(listed) == len(sent), f"the zone lists {sorted(listed)!r} after five creates"

    changes = read["ChangeBatch"]["Changes"]
    assert read["ChangeBatchSummary"]["ChangeCount"] == len(sent) == len(changes), (
        f"ChangeCount {read['ChangeBatchSummary']['ChangeCount']!r} with {len(changes)} changes"
    )
    assert read["ChangeBatch"].get("Comment") == "five records", f"batch comment {read['ChangeBatch']!r}"
    assert {c["Action"] for c in changes} == {"CREATE"}, f"actions {[c['Action'] for c in changes]!r}"
    from_history = {_key(c["ResourceRecordSet"]): _canon(c["ResourceRecordSet"]) for c in changes}
    assert from_history == listed, (
        f"the batch's record sets {from_history!r} differ from the zone's listing {listed!r}"
    )

    moved = {"Name": host, "Type": "A", "TTL": 120, "ResourceRecords": [{"Value": "192.0.2.9"}]}
    notes = listed[(f"notes.{apex}", "TXT", "")]
    second = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [
            {"Action": "UPSERT", "ResourceRecordSet": moved},
            {"Action": "DELETE", "ResourceRecordSet": notes},
        ]},
    )["ChangeInfo"]["Id"]
    assert re.fullmatch(r"/change/[A-Z0-9]+", second), f"change id {second!r}"
    assert second != first, "the second batch has the first batch's change id"
    later = _read_batch(ctx, r53, zone_id, second)
    got = sorted(
        ((c["Action"], _canon(c["ResourceRecordSet"])) for c in later["ChangeBatch"]["Changes"]),
        key=lambda pair: pair[0],
    )
    assert got == [("DELETE", notes), ("UPSERT", moved)], (
        f"the second batch reads back as {got!r}; the UPSERT holds only the value it wrote"
    )
    current = [rr for rr in _zone_records(r53, zone_id) if _key(rr) == (host, "A", "")]
    assert current == [moved], f"the zone lists {current!r} for the upserted record"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
