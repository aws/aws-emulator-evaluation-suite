"""refused-change-batch-leaves-no-entry-in-the-zone-change-history."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refused-change-batch-leaves-no-entry-in-the-zone-change-history"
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


def _clear_and_drop(r53, zone_id: str, apex: str) -> None:
    mine = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        mine += [
            {"Action": "DELETE", "ResourceRecordSet": s}
            for s in page["ResourceRecordSets"]
            if not (s["Name"] == apex and s["Type"] in ("NS", "SOA"))
        ]
    if mine:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": mine})
    r53.delete_hosted_zone(Id=zone_id)


def _bare(change_id: str) -> str:
    return change_id.split("/")[-1]


def _history(r53, zone_id: str) -> list:
    rows = []
    paginator = r53.get_paginator("list_hosted_zone_change_batches")
    for page in paginator.paginate(HostedZoneId=zone_id, SortOrder="ASCENDING"):
        rows += page["ChangeBatchSummaries"]
    return rows


def _rejection(call) -> tuple:
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the batch was accepted as {answer['ChangeInfo'].get('Id')!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A zone's change history holds one batch per accepted request only: a batch refused between
    two accepted ones is never listed, and the batches around it keep their order and counts.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name().lower()}.example.net."
    host = f"app.{apex}"

    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "refused batch history", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _clear_and_drop(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", zone_id), f"CreateHostedZone returned the zone id {zone_id!r}"

    def a_set(value: str) -> dict:
        return {"Name": host, "Type": "A", "TTL": 90, "ResourceRecords": [{"Value": value}]}

    before = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Comment": "first", "Changes": [{"Action": "CREATE", "ResourceRecordSet": a_set("192.0.2.61")}]},
    )
    got = _rejection(
        lambda: r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Comment": "duplicate create",
                "Changes": [{"Action": "CREATE", "ResourceRecordSet": a_set("192.0.2.62")}],
            },
        )
    )
    expected = (
        "InvalidChangeBatch",
        f"[Tried to create resource record set [name='{host}', type='A'] but it already exists]",
    )
    assert got == expected, f"a second CREATE of {host} gave {got!r}, expected {expected!r}"
    after = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Comment": "second", "Changes": [{"Action": "UPSERT", "ResourceRecordSet": a_set("192.0.2.63")}]},
    )
    change_ids = [made["ChangeInfo"]["Id"], before["ChangeInfo"]["Id"], after["ChangeInfo"]["Id"]]
    for change_id in change_ids:
        assert re.fullmatch(r"/change/C[A-Z0-9]+", change_id), f"a ChangeInfo.Id {change_id!r}"
    assert len(set(change_ids)) == 3, f"the zone create and the two accepted batches share ids: {change_ids!r}"
    accepted = [_bare(change_ids[1]), _bare(change_ids[2])]

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(15.0, min(120.0, left - 60.0)))
    while True:
        rows = _history(r53, zone_id)
        if accepted[-1] in {r["ChangeId"] for r in rows}:
            break
        assert time.monotonic() < deadline, f"the last accepted batch never listed; history {rows!r}"
        time.sleep(2)

    listed = [(r["Operation"], r["ChangeId"], r["ChangeCount"], r.get("Comment")) for r in rows]
    assert listed == [
        ("CreateHostedZone", _bare(change_ids[0]), 0, None),
        ("ChangeResourceRecordSets", accepted[0], 1, "first"),
        ("ChangeResourceRecordSets", accepted[1], 1, "second"),
    ], f"change history {listed!r}"

    want = (host, [{"Value": "192.0.2.63"}])
    while True:
        first = r53.list_resource_record_sets(
            HostedZoneId=zone_id, StartRecordName=host, StartRecordType="A", MaxItems="1"
        )["ResourceRecordSets"]
        seen = (first[0]["Name"], first[0]["ResourceRecords"]) if first else None
        if seen == want:
            break
        assert time.monotonic() < deadline, f"the record after the three batches {first!r}, expected {want!r}"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
