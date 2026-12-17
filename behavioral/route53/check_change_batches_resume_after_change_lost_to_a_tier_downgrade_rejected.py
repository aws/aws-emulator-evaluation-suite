"""change-batches-resume-after-change-lost-to-a-tier-downgrade-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batches-resume-after-change-lost-to-a-tier-downgrade-rejected"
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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the read was expected to be refused, but it answered: {answer!r}")


def _purge(r53, zone_id: str, apex: str) -> None:
    """Delete every record but the apex SOA and NS in one batch, then the zone."""
    batch = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] != apex or rrset["Type"] not in ("SOA", "NS"):
                batch.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if batch:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": batch})
    r53.delete_hosted_zone(Id=zone_id)


def _write(r53, zone_id: str, name: str, address: str) -> str:
    """UPSERT one A record; returns the bare change id."""
    rrset = {"Name": name, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": address}]}
    info = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": rrset}]},
    )["ChangeInfo"]
    return info["Id"].rsplit("/", 1)[-1]


def _history(r53, zone_id: str, **query) -> list:
    ids = []
    pages = r53.get_paginator("list_hosted_zone_change_batches").paginate(
        HostedZoneId=zone_id, SortOrder="ASCENDING", **query
    )
    for page in pages:
        ids.extend(s["ChangeId"] for s in page["ChangeBatchSummaries"])
    return ids


def _until(ctx, read, holds, what: str):
    """Read until ``holds(value)``, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 900.0) - 90.0)
    while True:
        value = read()
        if holds(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(2)


def _history_feature(r53, zone_id: str) -> tuple[str, dict]:
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    return zone["Config"].get("HostedZoneTier"), zone.get("Features", {}).get("ChangeHistory", {})


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After a zone moves to STANDARD and back to ADVANCED, resuming its history after a batch from
    before the downgrade is refused with InvalidInput; a batch made after the upgrade resumes.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-regrade-')}.test."
    host = f"app.{apex}"

    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "history across a downgrade", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _purge(r53, zone_id, apex), "NoSuchHostedZone"))

    early = _write(r53, zone_id, host, "192.0.2.21")
    early_next = _write(r53, zone_id, host, "192.0.2.22")
    _until(ctx, lambda: _history(r53, zone_id), lambda ids: early_next in ids, "early batches listed")
    before = _history(r53, zone_id, StartAfterChangeId=early)
    assert before == [early_next], f"resuming after the first record change: {before!r}"

    r53.update_hosted_zone_tier(HostedZoneId=zone_id, HostedZoneTier="STANDARD")
    _until(
        ctx,
        lambda: _history_feature(r53, zone_id),
        lambda got: got[0] == "STANDARD" and got[1].get("Status") == "DISABLED",
        "the downgrade to STANDARD",
    )
    r53.update_hosted_zone_tier(HostedZoneId=zone_id, HostedZoneTier="ADVANCED")
    _, feature = _until(
        ctx,
        lambda: _history_feature(r53, zone_id),
        lambda got: got[0] == "ADVANCED" and got[1].get("Status") == "ENABLED",
        "the upgrade back to ADVANCED",
    )
    assert "RetentionStartsAt" in feature, f"no retention start after the upgrade: {feature!r}"

    late = _write(r53, zone_id, host, "192.0.2.23")
    late_next = _write(r53, zone_id, host, "192.0.2.24")
    listed = _until(
        ctx, lambda: _history(r53, zone_id), lambda ids: late_next in ids, "later batches listed"
    )
    assert early not in listed and early_next not in listed, (
        f"batches from before the downgrade are still listed: {listed!r}"
    )

    code, msg = _refused(
        lambda: r53.list_hosted_zone_change_batches(
            HostedZoneId=zone_id, SortOrder="ASCENDING", StartAfterChangeId=early
        )
    )
    assert code == "InvalidInput", f"resuming after a batch lost to the downgrade gave {code!r}"
    assert msg == (
        "The specified StartAfterChangeId does not exist in this hosted zone's retained change "
        "history."
    ), f"InvalidInput message {msg!r}"

    after = _history(r53, zone_id, StartAfterChangeId=late)
    assert after == [late_next], f"resuming after the first batch since the upgrade: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
