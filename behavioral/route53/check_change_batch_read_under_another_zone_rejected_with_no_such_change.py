"""change-batch-read-under-another-zone-rejected-with-no-such-change."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-read-under-another-zone-rejected-with-no-such-change"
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


def _retire_zone(r53, zone_id: str, apex: str) -> None:
    """Delete what the check added to the zone, leaving the apex NS and SOA, then the zone."""
    added = [
        {"Action": "DELETE", "ResourceRecordSet": rrset}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
    ]
    if added:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": added})
    r53.delete_hosted_zone(Id=zone_id)


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the read was expected to be refused but returned {answer!r}")


def _advanced_zone(ctx, r53, stem: str) -> tuple[str, str]:
    apex = f"{ctx.unique_name(stem).lower()}.example.test."
    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "change batch scope", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _retire_zone(r53, z, apex), "NoSuchHostedZone"))
    return zone_id, apex


def _add_txt(r53, zone_id: str, name: str, text: str) -> str:
    answer = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": name, "Type": "TXT", "TTL": 60,
                        "ResourceRecords": [{"Value": f'"{text}"'}],
                    },
                }
            ]
        },
    )
    return answer["ChangeInfo"]["Id"].rsplit("/", 1)[-1]


def _batch_ids(r53, zone_id: str) -> list:
    return [
        s["ChangeId"]
        for page in r53.get_paginator("list_hosted_zone_change_batches").paginate(
            HostedZoneId=zone_id
        )
        for s in page["ChangeBatchSummaries"]
    ]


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change batch belongs to the history of the zone it changed: read under another zone of
    the same account it is NoSuchChange, while each zone reads its own batch.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetHostedZoneChangeBatch.html
    """
    r53 = ctx.client("route53")
    left_zone, left_apex = _advanced_zone(ctx, r53, "sim2real-behav-scl-")
    right_zone, right_apex = _advanced_zone(ctx, r53, "sim2real-behav-scr-")

    left_change = _add_txt(r53, left_zone, f"note.{left_apex}", "left")
    right_change = _add_txt(r53, right_zone, f"note.{right_apex}", "right")
    assert left_change and right_change and left_change != right_change, (
        f"change ids {left_change!r} and {right_change!r}"
    )

    for zone, change in ((left_zone, left_change), (right_zone, right_change)):
        _await(
            lambda z=zone: _batch_ids(r53, z),
            lambda listed, c=change: c in listed,
            "a zone's own change listed in its history",
        )

    own = r53.get_hosted_zone_change_batch(HostedZoneId=right_zone, ChangeId=right_change)
    names = [c["ResourceRecordSet"]["Name"] for c in own["ChangeBatch"]["Changes"]]
    assert names == [f"note.{right_apex}"], f"the zone's own batch changed {names!r}"
    mine = r53.get_hosted_zone_change_batch(HostedZoneId=left_zone, ChangeId=left_change)
    assert mine["ChangeBatchSummary"]["ChangeId"] == left_change, (
        f"the other zone's own batch summary {mine['ChangeBatchSummary']!r}"
    )

    got = _refusal(
        lambda: r53.get_hosted_zone_change_batch(HostedZoneId=left_zone, ChangeId=right_change)
    )
    assert got == (
        "NoSuchChange",
        "The specified change is not in this hosted zone's retained change history.",
    ), f"reading a batch under a zone it did not change answered {got!r}"

    listed = _batch_ids(r53, left_zone)
    assert left_change in listed and right_change not in listed, (
        f"the other zone's change is listed in this zone's history: {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
