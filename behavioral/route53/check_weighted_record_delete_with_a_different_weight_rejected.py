"""weighted-record-delete-with-a-different-weight-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "weighted-record-delete-with-a-different-weight-rejected"
GROUP = "record-delete-match"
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


def _sets_at(r53, zone_id: str, name: str) -> dict:
    """The A record sets listed at ``name``, keyed by SetIdentifier."""
    found = {}
    pages = r53.get_paginator("list_resource_record_sets").paginate(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType="A"
    )
    for page in pages:
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] != name or rrset["Type"] != "A":
                return found
            found[rrset.get("SetIdentifier")] = rrset
    return found


def _drop(r53, zone_id: str, name: str) -> None:
    left = list(_sets_at(r53, zone_id, name).values())
    if left:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in left]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _turned_down(call) -> tuple:
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the delete was accepted: {answer.get('ChangeInfo')!r}")


def _until(ctx, read, want: set, what: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 60.0)))
    while True:
        got = read()
        if set(got) == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: set identifiers {sorted(got)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting a weighted record set needs its current Weight: a DELETE naming another weight is
    refused and leaves both siblings, and the DELETE with the stored weight removes only that one.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name().lower()}.example.net."
    name = f"pool.{apex}"

    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "weighted delete match"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _drop(r53, z, name), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", zone_id), f"CreateHostedZone returned the zone id {zone_id!r}"

    def member(ident: str, weight: int, value: str) -> dict:
        return {
            "Name": name, "Type": "A", "TTL": 300, "SetIdentifier": ident, "Weight": weight,
            "ResourceRecords": [{"Value": value}],
        }

    north, south = member("north", 70, "192.0.2.71"), member("south", 30, "192.0.2.72")
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": s} for s in (north, south)]},
    )
    listed = _until(ctx, lambda: _sets_at(r53, zone_id, name), {"north", "south"}, "after the create")
    assert {k: v["Weight"] for k, v in listed.items()} == {"north": 70, "south": 30}, f"weights {listed!r}"

    wrong = {**north, "Weight": 30}
    got = _turned_down(
        lambda: r53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": wrong}]}
        )
    )
    expected = (
        "InvalidChangeBatch",
        f"[Tried to delete resource record set [name='{name}', type='A', set-identifier='north'] "
        "but the values provided do not match the current values]",
    )
    assert got == expected, f"a DELETE with weight 30 gave {got!r}, expected {expected!r}"
    kept = _sets_at(r53, zone_id, name)
    assert {k: v["Weight"] for k, v in kept.items()} == {"north": 70, "south": 30}, (
        f"after the refused DELETE the set holds {kept!r}"
    )

    r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": north}]}
    )
    rest = _until(ctx, lambda: _sets_at(r53, zone_id, name), {"south"}, "after the matching DELETE")
    assert (rest["south"]["Weight"], rest["south"]["ResourceRecords"]) == (30, [{"Value": "192.0.2.72"}]), (
        f"the sibling left behind {rest['south']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
