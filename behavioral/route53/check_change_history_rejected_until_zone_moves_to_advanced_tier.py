"""change-history-rejected-until-zone-moves-to-advanced-tier."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-history-rejected-until-zone-moves-to-advanced-tier"
GROUP = "change-history"
SERVICES = ["route53"]

_NOT_ENABLED = "Change History is not enabled for the specified hosted zone."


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


def _clear_zone(r53, zone_id: str, apex: str) -> None:
    """Delete every record but the apex NS and SOA, then the zone itself."""
    extra = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        extra.extend(
            {"Action": "DELETE", "ResourceRecordSet": rr}
            for rr in page["ResourceRecordSets"]
            if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA"))
        )
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": extra})
    r53.delete_hosted_zone(Id=zone_id)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _publish(r53, zone_id: str, name: str, value: str) -> str:
    """CREATE one A record; returns the change id without its /change/ prefix."""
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
    return answer["ChangeInfo"]["Id"].rsplit("/", 1)[-1]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A STANDARD zone refuses its change history with FeatureNotEnabled; once moved to ADVANCED
    the history holds only changes made after the move, and an earlier change is NoSuchChange.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-tiers.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-tier-')}.test."

    created = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "tier move"},
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _clear_zone(r53, zone_id, apex), "NoSuchHostedZone"))

    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    assert zone["Config"].get("HostedZoneTier") == "STANDARD", f"default tier {zone['Config']!r}"
    history = zone.get("Features", {}).get("ChangeHistory", {})
    assert history.get("Status") == "DISABLED", f"ChangeHistory on a STANDARD zone {history!r}"
    assert "RetentionStartsAt" not in history, f"STANDARD zone has a retention start {history!r}"

    before = _publish(r53, zone_id, f"before.{apex}", "192.0.2.20")

    code, msg = _refusal(lambda: r53.list_hosted_zone_change_batches(HostedZoneId=zone_id))
    assert code == "FeatureNotEnabled", f"listing a STANDARD zone's history gave {code!r}"
    assert msg == _NOT_ENABLED, f"FeatureNotEnabled message {msg!r}"
    code, msg = _refusal(
        lambda: r53.list_resource_record_set_changes(HostedZoneId=zone_id)
    )
    assert code == "FeatureNotEnabled", f"a STANDARD zone's record changes gave {code!r}"
    assert msg == _NOT_ENABLED, f"FeatureNotEnabled message {msg!r}"

    r53.update_hosted_zone_tier(HostedZoneId=zone_id, HostedZoneTier="ADVANCED")
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 90.0)
    while True:
        zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
        history = zone.get("Features", {}).get("ChangeHistory", {})
        if history.get("Status") == "ENABLED":
            break
        assert time.monotonic() < deadline, f"ChangeHistory after the move to ADVANCED {history!r}"
        time.sleep(2)
    assert zone["Config"].get("HostedZoneTier") == "ADVANCED", f"tier after the move {zone['Config']!r}"
    assert "RetentionStartsAt" in history, f"no retention start after the move {history!r}"

    after = _publish(r53, zone_id, f"after.{apex}", "192.0.2.21")

    while True:
        listed = [
            b["ChangeId"]
            for page in r53.get_paginator("list_hosted_zone_change_batches").paginate(
                HostedZoneId=zone_id
            )
            for b in page["ChangeBatchSummaries"]
        ]
        if after in listed:
            break
        assert time.monotonic() < deadline, f"the change made after the move never listed: {listed!r}"
        time.sleep(2)
    assert listed == [after], f"history after the move {listed!r}, expected only {after!r}"

    code, msg = _refusal(
        lambda: r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=before)
    )
    assert code == "NoSuchChange", f"reading a change from before the move gave {code!r}"
    assert msg == "The specified change is not in this hosted zone's retained change history.", (
        f"NoSuchChange message {msg!r}"
    )
    kept = r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=after)
    assert kept["ChangeBatchSummary"]["ChangeId"] == after, f"summary {kept['ChangeBatchSummary']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
