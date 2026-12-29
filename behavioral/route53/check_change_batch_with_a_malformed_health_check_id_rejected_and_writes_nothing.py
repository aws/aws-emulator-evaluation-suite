"""change-batch-with-a-malformed-health-check-id-rejected-and-writes-nothing."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-with-a-malformed-health-check-id-rejected-and-writes-nothing"
GROUP = "record-health-check-reference"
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


def _owned_sets(r53, zone_id: str, apex: str) -> list:
    """Every record set in the zone except the apex NS and SOA that Route 53 made."""
    found = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"):
                continue
            found.append(rrset)
    return found


def _remove_zone(r53, zone_id: str, apex: str) -> None:
    sets = _owned_sets(r53, zone_id, apex)
    if sets:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in sets]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _refusal(call) -> tuple:
    """The (code, message) a call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted: {answer.get('ChangeInfo')!r}")


def _await_names(ctx, r53, zone_id: str, apex: str, want: set) -> dict:
    """Poll until the zone's own record names equal ``want``; the sets by name."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 60.0)))
    while True:
        got = {s["Name"]: s for s in _owned_sets(r53, zone_id, apex)}
        if set(got) == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the zone holds {sorted(got)!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A batch whose weighted record carries an upper-case UUID as its HealthCheckId is refused as
    InvalidChangeBatch and writes none of its changes; the same batch without the id is accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name().lower()}.example.net."
    plain = f"plain.{apex}"
    weighted = f"weighted.{apex}"

    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "malformed health check reference"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _remove_zone(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", zone_id), f"CreateHostedZone returned the zone id {zone_id!r}"

    plain_set = {"Name": plain, "Type": "A", "TTL": 120, "ResourceRecords": [{"Value": "192.0.2.41"}]}

    def weighted_set(**extra) -> dict:
        return {
            "Name": weighted,
            "Type": "A",
            "TTL": 120,
            "SetIdentifier": "east",
            "Weight": 40,
            "ResourceRecords": [{"Value": "192.0.2.42"}],
            **extra,
        }

    def batch(second: dict) -> dict:
        return {
            "Changes": [
                {"Action": "CREATE", "ResourceRecordSet": plain_set},
                {"Action": "CREATE", "ResourceRecordSet": second},
            ]
        }

    # A health check id is a lower-case UUID; the upper-case spelling is no id form.
    malformed = str(uuid.uuid4()).upper()
    got = _refusal(
        lambda: r53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch=batch(weighted_set(HealthCheckId=malformed))
        )
    )
    expected = ("InvalidChangeBatch", "[Invalid Health Check ID.]")
    assert got == expected, f"a batch with a malformed health check id gave {got!r}, expected {expected!r}"

    held = _await_names(ctx, r53, zone_id, apex, set())
    assert held == {}, f"the refused batch still wrote record sets: {sorted(held)!r}"

    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=batch(weighted_set()))
    held = _await_names(ctx, r53, zone_id, apex, {plain, weighted})
    stored = held[weighted]
    assert "HealthCheckId" not in stored, f"the accepted weighted record {stored!r}"
    assert (stored.get("SetIdentifier"), stored.get("Weight")) == ("east", 40), (
        f"the accepted weighted record {stored!r}"
    )
    assert held[plain]["ResourceRecords"] == [{"Value": "192.0.2.41"}], (
        f"the accepted plain record {held[plain]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
