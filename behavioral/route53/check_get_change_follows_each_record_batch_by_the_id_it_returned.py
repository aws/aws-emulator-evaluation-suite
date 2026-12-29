"""get-change-follows-each-record-batch-by-the-id-it-returned."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-change-follows-each-record-batch-by-the-id-it-returned"
GROUP = "change-tracking"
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


def _change(r53, zone_id: str, batch: dict) -> dict:
    """Submit one change batch; a PriorRequestNotComplete answer is waited out a bounded number of times."""
    for attempt in range(6):
        try:
            return r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=batch)["ChangeInfo"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PriorRequestNotComplete" or attempt == 5:
                raise
            time.sleep(1.0 * (2**attempt))
    raise AssertionError("unreachable")


def _clear_and_delete_zone(r53, zone_id: str) -> None:
    """Delete every record set the check added, then the zone itself."""
    kwargs = {"HostedZoneId": zone_id}
    doomed = []
    while True:
        page = r53.list_resource_record_sets(**kwargs)
        doomed.extend(s for s in page["ResourceRecordSets"] if s["Type"] not in ("NS", "SOA"))
        if not page.get("IsTruncated"):
            break
        kwargs["StartRecordName"] = page["NextRecordName"]
        kwargs["StartRecordType"] = page["NextRecordType"]
    if doomed:
        _change(r53, zone_id, {"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in doomed]})
    r53.delete_hosted_zone(Id=zone_id)


def _until_insync(ctx, r53, change_id: str) -> dict:
    """GetChange on ``change_id`` until it reads INSYNC; raises when the wait runs out."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        info = r53.get_change(Id=change_id)["ChangeInfo"]
        if info["Status"] == "INSYNC":
            return info
        if time.monotonic() > deadline:
            raise AssertionError(f"change never reached INSYNC; last status {info['Status']!r}")
        time.sleep(2.0)


def _txt(r53, zone_id: str, name: str) -> list:
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType="TXT", MaxItems="1"
    )
    return [
        r["Value"]
        for s in page["ResourceRecordSets"]
        if s["Name"] == name and s["Type"] == "TXT"
        for r in s["ResourceRecords"]
    ]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetChange, given the Id a ChangeResourceRecordSets call returned, reads back that batch: its
    comment and submission time, settling INSYNC, while a later batch's Id reads back the later batch.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_GetChange.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-chgid-').lower().replace('_', '-')}.example.net."
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real change tracking", "PrivateZone": False},
    )
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _clear_and_delete_zone(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone["HostedZone"]["Id"]), f"zone id shape: {zone['HostedZone']['Id']!r}"
    assert re.fullmatch(r"/change/[A-Z0-9]+", zone["ChangeInfo"]["Id"]), f"zone change id shape: {zone['ChangeInfo']['Id']!r}"

    name = f"note.{apex}"
    first_comment = f"first batch {uuid.uuid4().hex[:12]}"
    second_comment = f"second batch {uuid.uuid4().hex[:12]}"

    def _record(value: str, action: str) -> dict:
        return {
            "Action": action,
            "ResourceRecordSet": {
                "Name": name, "Type": "TXT", "TTL": 120, "ResourceRecords": [{"Value": f'"{value}"'}],
            },
        }

    first = _change(r53, zone_id, {"Comment": first_comment, "Changes": [_record("one", "CREATE")]})
    assert re.fullmatch(r"/change/[A-Z0-9]+", first["Id"]), f"change id shape: {first['Id']!r}"
    assert first["Status"] in ("PENDING", "INSYNC"), f"status on submission: {first['Status']!r}"
    assert first["Comment"] == first_comment, f"comment on submission: {first.get('Comment')!r}"

    second = _change(r53, zone_id, {"Comment": second_comment, "Changes": [_record("two", "UPSERT")]})
    assert re.fullmatch(r"/change/[A-Z0-9]+", second["Id"]), f"change id shape: {second['Id']!r}"
    assert second["Id"] != first["Id"], "two batches were given the same change id"
    assert second["Id"] != zone["ChangeInfo"]["Id"], "a record batch reused the zone creation's change id"

    for submitted, comment in ((first, first_comment), (second, second_comment)):
        read = _until_insync(ctx, r53, submitted["Id"])
        assert read["Id"] == submitted["Id"], f"GetChange answered for {read['Id']!r}, asked {submitted['Id']!r}"
        assert read.get("Comment") == comment, (
            f"GetChange comment {read.get('Comment')!r}, the batch was submitted with {comment!r}"
        )
        assert read["SubmittedAt"] == submitted["SubmittedAt"], (
            f"GetChange SubmittedAt {read['SubmittedAt']!r} != submission's {submitted['SubmittedAt']!r}"
        )

    values = _txt(r53, zone_id, name)
    assert values == ['"two"'], f"record after both batches holds {values!r}, expected the second batch's value"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
