"""change-batch-shows-lowercased-names-and-only-upserted-values."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-shows-lowercased-names-and-only-upserted-values"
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


def _own_sets(r53, zone_id: str, apex: str) -> list[dict]:
    return [
        s
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for s in page["ResourceRecordSets"]
        if not (s["Name"] == apex and s["Type"] in ("NS", "SOA"))
    ]


def _drop_zone(r53, zone_id: str, apex: str) -> None:
    """Remove the zone's own record sets in one batch, then the zone."""
    mine = [{"Action": "DELETE", "ResourceRecordSet": s} for s in _own_sets(r53, zone_id, apex)]
    if mine:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": mine})
    r53.delete_hosted_zone(Id=zone_id)


def _batch_when_recorded(ctx, r53, zone_id: str, change_id: str) -> dict:
    """GetHostedZoneChangeBatch, once the history has recorded the batch."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 900.0) - 60.0)
    while True:
        try:
            return r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=change_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchChange" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _shape(change: dict) -> tuple:
    rrset = change["ResourceRecordSet"]
    return (
        change["Action"],
        rrset["Name"],
        rrset["Type"],
        rrset.get("TTL"),
        sorted(r["Value"] for r in rrset.get("ResourceRecords", [])),
    )


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A recorded change batch lists each change's Action and record set in ListResourceRecordSets
    form, the name lowercased with a trailing dot, and an UPSERT shows only the values it wrote.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-form-').lower()}.test."
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real batch form", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _drop_zone(r53, z, apex), "NoSuchHostedZone"))

    host = f"Web.{apex.rstrip('.').upper()}"
    note = f"Note.{apex.rstrip('.')}"
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": host, "Type": "A", "TTL": 300,
                        "ResourceRecords": [{"Value": "192.0.2.50"}],
                    },
                }
            ]
        },
    )
    second = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Comment": "move web",
            "Changes": [
                {
                    "Action": "UPSERT",
                    "ResourceRecordSet": {
                        "Name": host, "Type": "A", "TTL": 60,
                        "ResourceRecords": [{"Value": "192.0.2.51"}, {"Value": "192.0.2.52"}],
                    },
                },
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": note, "Type": "TXT", "TTL": 300,
                        "ResourceRecords": [{"Value": '"moved"'}],
                    },
                },
            ],
        },
    )

    batch = _batch_when_recorded(ctx, r53, zone_id, second["ChangeInfo"]["Id"])
    seen = sorted(_shape(c) for c in batch["ChangeBatch"]["Changes"])
    expected = sorted([
        ("UPSERT", f"web.{apex}", "A", 60, ["192.0.2.51", "192.0.2.52"]),
        ("CREATE", f"note.{apex}", "TXT", 300, ['"moved"']),
    ])
    assert seen == expected, f"the recorded batch holds {seen!r}, expected {expected!r}"
    assert "192.0.2.50" not in repr(batch["ChangeBatch"]), (
        f"the UPSERT's batch carries the value it replaced: {batch['ChangeBatch']!r}"
    )
    assert batch["ChangeBatchSummary"]["ChangeCount"] == 2, (
        f"summary {batch['ChangeBatchSummary']!r}, expected ChangeCount 2"
    )
    assert batch["ChangeBatch"].get("Comment") == "move web", (
        f"recorded batch comment {batch['ChangeBatch'].get('Comment')!r}"
    )

    live = {(s["Name"], s["Type"]): s for s in _own_sets(r53, zone_id, apex)}
    for change in batch["ChangeBatch"]["Changes"]:
        rrset = change["ResourceRecordSet"]
        listed = live.get((rrset["Name"], rrset["Type"]))
        assert listed is not None, f"{rrset['Name']!r} {rrset['Type']} is not listed: {sorted(live)!r}"
        assert _shape({"Action": change["Action"], "ResourceRecordSet": listed}) == _shape(change), (
            f"history shows {rrset!r}, ListResourceRecordSets shows {listed!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
