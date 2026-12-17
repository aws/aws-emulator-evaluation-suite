"""change-history-lists-each-weighted-set-of-one-name-as-its-own-entry."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-history-lists-each-weighted-set-of-one-name-as-its-own-entry"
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


def _clear_and_delete(r53, zone_id: str, apex: str) -> None:
    """Remove the records the check wrote, keeping the apex NS and SOA, then delete the zone."""
    doomed = [
        {"Action": "DELETE", "ResourceRecordSet": rrset}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
    ]
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _weighted(name: str, label: str, weight: int, address: str) -> dict:
    return {
        "Name": name,
        "Type": "A",
        "SetIdentifier": label,
        "Weight": weight,
        "TTL": 120,
        "ResourceRecords": [{"Value": address}],
    }


def _history(r53, zone_id: str, name: str, rtype: str) -> list:
    entries = []
    for page in r53.get_paginator("list_resource_record_set_changes").paginate(
        HostedZoneId=zone_id, RecordName=name, RecordType=rtype, SortOrder="ASCENDING"
    ):
        entries.extend(page["ResourceRecordSetChanges"])
    return entries


def _cell(entry: dict) -> tuple:
    rrset = entry["ResourceRecordSet"]
    return (
        entry["ChangeId"],
        entry["Action"],
        rrset.get("SetIdentifier"),
        rrset.get("Weight"),
        tuple(r["Value"] for r in rrset.get("ResourceRecords", [])),
    )


def _await(read, done, what: str, budget_s: float = 120.0):
    """Repeat ``read()`` until ``done`` holds for its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f} s; last read {answer!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Weighted record sets that share a name and type are listed in a zone's record change
    history as one entry per set and change, each carrying its own SetIdentifier and Weight.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListResourceRecordSetChanges.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-wgt-').lower()}.example.test."
    shared = f"svc.{apex}"
    other = f"www.{apex}"

    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "weighted history", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(
        _teardown(lambda z=zone_id: _clear_and_delete(r53, z, apex), "NoSuchHostedZone")
    )
    tier = made["HostedZone"]["Config"].get("HostedZoneTier")
    assert tier == "ADVANCED", f"zone created at tier {tier!r}"

    pair = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {"Action": "CREATE", "ResourceRecordSet": _weighted(shared, "east", 70, "192.0.2.21")},
                {"Action": "CREATE", "ResourceRecordSet": _weighted(shared, "west", 30, "192.0.2.22")},
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": other, "Type": "A", "TTL": 120,
                        "ResourceRecords": [{"Value": "192.0.2.23"}],
                    },
                },
            ]
        },
    )
    shift = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {"Action": "UPSERT", "ResourceRecordSet": _weighted(shared, "west", 5, "192.0.2.24")}
            ]
        },
    )
    first = pair["ChangeInfo"]["Id"].rsplit("/", 1)[-1]
    second = shift["ChangeInfo"]["Id"].rsplit("/", 1)[-1]
    assert first != second and first and second, f"change ids {first!r} and {second!r}"

    entries = _await(
        lambda: _history(r53, zone_id, shared, "A"),
        lambda got: len(got) >= 3,
        f"three history entries for {shared} A",
        budget_s=180.0,
    )

    cells = [_cell(e) for e in entries]
    assert len(cells) == 3, f"history of the shared name and type: {cells!r}"
    # Entries of one batch are not ordered among themselves; the batches are, ascending.
    assert set(cells[:2]) == {
        (first, "CREATE", "east", 70, ("192.0.2.21",)),
        (first, "CREATE", "west", 30, ("192.0.2.22",)),
    }, f"entries of the first batch {cells[:2]!r}"
    assert cells[2] == (second, "UPSERT", "west", 5, ("192.0.2.24",)), (
        f"entry of the second batch {cells[2]!r}"
    )
    names = {(e["ResourceRecordSet"]["Name"], e["ResourceRecordSet"]["Type"]) for e in entries}
    assert names == {(shared, "A")}, f"a filtered history listed other records: {names!r}"

    batch = r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=first)
    assert batch["ChangeBatchSummary"]["ChangeCount"] == 3, (
        f"first batch summary {batch['ChangeBatchSummary']!r}"
    )

    live = {
        s["SetIdentifier"]: s["Weight"]
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for s in page["ResourceRecordSets"]
        if s["Name"] == shared and s["Type"] == "A"
    }
    assert live == {"east": 70, "west": 5}, f"weighted sets served at {shared!r}: {live!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
