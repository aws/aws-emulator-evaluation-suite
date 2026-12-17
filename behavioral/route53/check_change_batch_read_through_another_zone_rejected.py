"""change-batch-read-through-another-zone-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-read-through-another-zone-rejected"
GROUP = "change-history"
SERVICES = ["route53"]

_NOT_RETAINED = "The specified change is not in this hosted zone's retained change history."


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


def _drop_zone(r53, zone_id: str, apex: str) -> None:
    """Remove the zone's own record sets in one batch, then the zone."""
    mine = [
        {"Action": "DELETE", "ResourceRecordSet": s}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for s in page["ResourceRecordSets"]
        if not (s["Name"] == apex and s["Type"] in ("NS", "SOA"))
    ]
    if mine:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": mine})
    r53.delete_hosted_zone(Id=zone_id)


def _advanced_zone(ctx, r53, label: str) -> tuple[str, str]:
    apex = f"{ctx.unique_name(f'sim2real-behav-{label}-').lower()}.test."
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real cross-zone read", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id, a=apex: _drop_zone(r53, z, a), "NoSuchHostedZone"))
    return zone_id, apex


def _publish(r53, zone_id: str, name: str, value: str) -> str:
    """CREATE one A record set; returns the bare change id."""
    answer = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": name, "Type": "A", "TTL": 300,
                        "ResourceRecords": [{"Value": value}],
                    },
                }
            ]
        },
    )
    return answer["ChangeInfo"]["Id"].split("/")[-1]


def _read_when_recorded(ctx, r53, zone_id: str, change_id: str) -> dict:
    """GetHostedZoneChangeBatch in the batch's own zone, once the history has recorded it."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 900.0) - 90.0)
    while True:
        try:
            return r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=change_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchChange" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) the call raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the read succeeded, expected a refusal: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change batch is read only through the zone it changed: GetHostedZoneChangeBatch with
    another ADVANCED zone's id is NoSuchChange, while each batch reads back in its own zone.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetHostedZoneChangeBatch.html
    """
    r53 = ctx.client("route53")
    east_id, east = _advanced_zone(ctx, r53, "east")
    west_id, west = _advanced_zone(ctx, r53, "west")

    east_change = _publish(r53, east_id, f"svc.{east}", "192.0.2.40")
    west_change = _publish(r53, west_id, f"svc.{west}", "192.0.2.41")

    own_east = _read_when_recorded(ctx, r53, east_id, east_change)
    own_west = _read_when_recorded(ctx, r53, west_id, west_change)
    for got, change_id, name in ((own_east, east_change, east), (own_west, west_change, west)):
        assert got["ChangeBatchSummary"]["ChangeId"] == change_id, (
            f"own-zone read summary {got['ChangeBatchSummary']!r}, expected change {change_id!r}"
        )
        names = [c["ResourceRecordSet"]["Name"] for c in got["ChangeBatch"]["Changes"]]
        assert names == [f"svc.{name}"], f"own-zone read listed record names {names!r}"

    crossed = _refusal(
        lambda: r53.get_hosted_zone_change_batch(HostedZoneId=west_id, ChangeId=east_change)
    )
    assert crossed == ("NoSuchChange", _NOT_RETAINED), (
        f"reading one zone's batch through another zone gave {crossed!r}"
    )
    reverse = _refusal(
        lambda: r53.get_hosted_zone_change_batch(HostedZoneId=east_id, ChangeId=west_change)
    )
    assert reverse == ("NoSuchChange", _NOT_RETAINED), (
        f"the reverse cross-zone read gave {reverse!r}"
    )

    west_ids = [
        s["ChangeId"]
        for page in r53.get_paginator("list_hosted_zone_change_batches").paginate(
            HostedZoneId=west_id
        )
        for s in page["ChangeBatchSummaries"]
    ]
    assert west_change in west_ids and east_change not in west_ids, (
        f"the second zone's history lists {west_ids!r}; it must hold its own batch and not the other"
    )

    again = r53.get_hosted_zone_change_batch(HostedZoneId=east_id, ChangeId=east_change)
    assert again["ChangeBatch"] == own_east["ChangeBatch"], (
        f"the batch read back in its own zone changed: {again['ChangeBatch']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
