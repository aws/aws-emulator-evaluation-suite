"""change-batches-resume-after-another-zones-change-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batches-resume-after-another-zones-change-rejected"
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


def _remove_zone(r53, zone_id: str, apex: str) -> None:
    """Delete the records the check wrote in one batch, then the zone."""
    mine = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] != apex or rrset["Type"] not in ("SOA", "NS"):
                mine.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if mine:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": mine})
    r53.delete_hosted_zone(Id=zone_id)


def _advanced_zone(ctx, r53, label: str) -> tuple[str, str]:
    apex = f"{ctx.unique_name(f'sim2real-behav-{label}-')}.test."
    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "change history resume", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _remove_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    return zone_id, apex


def _put_text(r53, zone_id: str, name: str, value: str) -> str:
    """UPSERT one TXT record; returns the bare change id."""
    rrset = {"Name": name, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": f'"{value}"'}]}
    info = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": rrset}]},
    )["ChangeInfo"]
    return info["Id"].rsplit("/", 1)[-1]


def _listed(r53, zone_id: str, **query) -> list:
    ids = []
    pages = r53.get_paginator("list_hosted_zone_change_batches").paginate(
        HostedZoneId=zone_id, SortOrder="ASCENDING", **query
    )
    for page in pages:
        ids.extend(s["ChangeId"] for s in page["ChangeBatchSummaries"])
    return ids


def _await_listed(ctx, r53, zone_id: str, wanted: str) -> list:
    """Poll the zone's history until ``wanted`` appears in it."""
    deadline = time.monotonic() + max(30.0, (ctx.time_left() or 900.0) - 90.0)
    while True:
        ids = _listed(r53, zone_id)
        if wanted in ids:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"change {wanted!r} never entered the history; listed {ids!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Resuming a zone's change history after a change batch that belongs to another hosted zone is
    refused with InvalidInput, while resuming after one of the zone's own batches lists what follows.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHostedZoneChangeBatches.html
    """
    r53 = ctx.client("route53")
    home_id, home_apex = _advanced_zone(ctx, r53, "home")
    other_id, other_apex = _advanced_zone(ctx, r53, "away")

    first = _put_text(r53, home_id, f"svc.{home_apex}", "one")
    second = _put_text(r53, home_id, f"svc.{home_apex}", "two")
    foreign = _put_text(r53, other_id, f"svc.{other_apex}", "elsewhere")

    home_ids = _await_listed(ctx, r53, home_id, second)
    assert foreign not in home_ids, f"another zone's batch shows in this zone's history: {home_ids!r}"
    assert home_ids.index(first) < home_ids.index(second), f"history order {home_ids!r}"
    other_ids = _await_listed(ctx, r53, other_id, foreign)
    assert first not in other_ids and second not in other_ids, (
        f"this zone's batches show in the other zone's history: {other_ids!r}"
    )

    resumed = _listed(r53, home_id, StartAfterChangeId=first)
    assert resumed == [second], f"batches after the zone's own first change: {resumed!r}"

    code, msg = _refused(
        lambda: r53.list_hosted_zone_change_batches(
            HostedZoneId=home_id, SortOrder="ASCENDING", StartAfterChangeId=foreign
        )
    )
    assert code == "InvalidInput", f"resuming after another zone's change batch gave {code!r}"
    assert msg == (
        "The specified StartAfterChangeId does not exist in this hosted zone's retained change "
        "history."
    ), f"InvalidInput message {msg!r}"

    again = _listed(r53, home_id, StartAfterChangeId=first)
    assert again == [second], f"the refusal disturbed the zone's own resume point: {again!r}"
    in_other = _listed(r53, other_id, StartAfterChangeId=foreign)
    assert in_other == [], f"batches after the other zone's last change, in its own zone: {in_other!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
