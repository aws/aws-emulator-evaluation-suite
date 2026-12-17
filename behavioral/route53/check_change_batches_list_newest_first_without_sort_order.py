"""change-batches-list-newest-first-without-sort-order."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batches-list-newest-first-without-sort-order"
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


def _bare(change_id: str) -> str:
    """The change id without the /change/ path prefix."""
    return change_id.split("/")[-1]


def _txt(r53, zone_id: str, name: str, text: str) -> str:
    """UPSERT one TXT record set; returns its bare change id."""
    answer = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "UPSERT",
                    "ResourceRecordSet": {
                        "Name": name, "Type": "TXT", "TTL": 60,
                        "ResourceRecords": [{"Value": f'"{text}"'}],
                    },
                }
            ]
        },
    )
    return _bare(answer["ChangeInfo"]["Id"])


def _all_ids(r53, zone_id: str, **params) -> list[str]:
    ids = []
    for page in r53.get_paginator("list_hosted_zone_change_batches").paginate(
        HostedZoneId=zone_id, **params
    ):
        ids.extend(s["ChangeId"] for s in page["ChangeBatchSummaries"])
    return ids


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With no SortOrder, ListHostedZoneChangeBatches lists newest first, page by page: the
    default listing is the ASCENDING listing reversed, and a one-item page starts at the latest.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-order-').lower()}.test."

    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real default order", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _drop_zone(r53, z, apex), "NoSuchHostedZone"))
    creation = _bare(zone["ChangeInfo"]["Id"])

    submitted = [
        _txt(r53, zone_id, f"alpha.{apex}", "one"),
        _txt(r53, zone_id, f"bravo.{apex}", "two"),
        _txt(r53, zone_id, f"alpha.{apex}", "three"),
    ]

    # The history may record a batch a moment after the change call returns.
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 900.0) - 60.0)
    while True:
        default = _all_ids(r53, zone_id)
        if len(default) >= 4:
            break
        assert time.monotonic() < deadline, f"only {len(default)} batch(es) ever listed: {default!r}"
        time.sleep(2)

    newest_first = list(reversed([creation, *submitted]))
    assert default == newest_first, (
        f"the listing without SortOrder is {default!r}, expected newest first {newest_first!r}"
    )
    ascending = _all_ids(r53, zone_id, SortOrder="ASCENDING")
    assert ascending == list(reversed(default)), (
        f"ASCENDING gave {ascending!r}, not the default listing {default!r} reversed"
    )

    first = r53.list_hosted_zone_change_batches(HostedZoneId=zone_id, MaxResults="1")
    page_one = [s["ChangeId"] for s in first["ChangeBatchSummaries"]]
    assert page_one == [submitted[-1]], f"a one-item default page held {page_one!r}"
    assert first.get("NextToken"), f"a one-item page of four batches carried no NextToken: {first!r}"
    second = r53.list_hosted_zone_change_batches(
        HostedZoneId=zone_id, MaxResults="1", NextToken=first["NextToken"]
    )
    page_two = [s["ChangeId"] for s in second["ChangeBatchSummaries"]]
    assert page_two == [submitted[-2]], f"the next default page held {page_two!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
