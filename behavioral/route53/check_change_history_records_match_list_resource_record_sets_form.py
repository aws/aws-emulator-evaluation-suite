"""change-history-records-match-list-resource-record-sets-form."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-history-records-match-list-resource-record-sets-form"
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
    """One request removes all records but the apex NS and SOA; then the zone is deleted."""
    drop = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        drop += [{"Action": "DELETE", "ResourceRecordSet": rr} for rr in page["ResourceRecordSets"]
                 if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA"))]
    if drop:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": drop})
    r53.delete_hosted_zone(Id=zone_id)


def _key(rr: dict) -> tuple:
    return rr["Name"], rr["Type"], rr.get("SetIdentifier", "")


def _listed(r53, zone_id: str, apex: str) -> dict:
    """Every record set besides the apex NS and SOA, keyed by name, type and set identifier."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rr in page["ResourceRecordSets"]:
            if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA")):
                out[_key(rr)] = rr
    return out


def _poll(ctx, read, ready, what: str):
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60.0)))
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each record a change batch wrote reads back from GetHostedZoneChangeBatch and
    ListResourceRecordSetChanges exactly as ListResourceRecordSets returns it, for simple,
    multi-value, weighted and alias records, with names normalised the same way.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-histfmt-').lower()}.test."
    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real history format", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _clear_and_delete(r53, zone_id, apex), "NoSuchHostedZone"))
    zone_short = zone_id.rsplit("/", 1)[-1]
    assert zone_id == f"/hostedzone/{zone_short}", f"hosted zone id {zone_id!r}"

    host = f"host.{apex}"
    submitted = [
        {"Name": f"Host.{apex}", "Type": "A", "TTL": 300,
         "ResourceRecords": [{"Value": "192.0.2.7"}, {"Value": "192.0.2.8"}]},
        {"Name": f"mail.{apex}", "Type": "MX", "TTL": 3600,
         "ResourceRecords": [{"Value": f"10 {host}"}, {"Value": f"20 backup.{apex}"}]},
        {"Name": f"note.{apex}", "Type": "TXT", "TTL": 120,
         "ResourceRecords": [{"Value": '"part one" "part two"'}]},
        {"Name": f"blue.{apex}", "Type": "CNAME", "TTL": 60, "SetIdentifier": "blue",
         "Weight": 70, "ResourceRecords": [{"Value": host}]},
        {"Name": f"blue.{apex}", "Type": "CNAME", "TTL": 60, "SetIdentifier": "green",
         "Weight": 30, "ResourceRecords": [{"Value": f"mail.{apex}"}]},
        {"Name": f"edge.{apex}", "Type": "A",
         "AliasTarget": {"HostedZoneId": zone_short, "DNSName": host.rstrip("."),
                         "EvaluateTargetHealth": False}},
    ]
    reply = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Comment": "sim2real mixed records",
                     "Changes": [{"Action": "CREATE", "ResourceRecordSet": rr} for rr in submitted]},
    )
    change_id = reply["ChangeInfo"]["Id"]
    assert change_id.startswith("/change/C"), f"ChangeInfo.Id {change_id!r}"

    live = _poll(ctx, lambda: _listed(r53, zone_id, apex), lambda got: len(got) == 6,
                 "six record sets listed")
    assert set(live) == {_key({**rr, "Name": rr["Name"].lower()}) for rr in submitted}, (
        f"listed keys {sorted(live)!r}"
    )

    batch = _poll(
        ctx,
        lambda: _batch_or_none(r53, zone_id, change_id),
        lambda got: got is not None,
        "the change batch readable from history",
    )
    changes = batch["ChangeBatch"]["Changes"]
    assert [c["Action"] for c in changes] == ["CREATE"] * 6, f"actions {changes!r}"
    from_batch = {_key(c["ResourceRecordSet"]): c["ResourceRecordSet"] for c in changes}
    assert from_batch == live, (
        f"history batch records {from_batch!r} differ from ListResourceRecordSets {live!r}"
    )

    for key in ((host, "A", ""), (f"blue.{apex}", "CNAME", "green"), (f"edge.{apex}", "A", "")):
        history = _poll(
            ctx,
            lambda k=key: [
                c for page in r53.get_paginator("list_resource_record_set_changes").paginate(
                    HostedZoneId=zone_id, RecordName=k[0], RecordType=k[1])
                for c in page["ResourceRecordSetChanges"]
                if c["ResourceRecordSet"].get("SetIdentifier", "") == k[2]
            ],
            lambda got: len(got) >= 1,
            f"history of {key!r}",
        )
        assert [c["ResourceRecordSet"] for c in history] == [live[key]], (
            f"record history of {key!r} is {history!r}, listed record {live[key]!r}"
        )


def _batch_or_none(r53, zone_id: str, change_id: str):
    """The change batch, or None while history does not hold it yet."""
    try:
        return r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=change_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchChange":
            return None
        raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
