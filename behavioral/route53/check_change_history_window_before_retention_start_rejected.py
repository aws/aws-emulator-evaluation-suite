"""change-history-window-before-retention-start-rejected."""
from __future__ import annotations

import re
import time
import uuid
from datetime import timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-history-window-before-retention-start-rejected"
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) that ``fn`` is refused with; success raises with its answer."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {got!r}")


def _iso(moment) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _listed_ids(r53, zone_id: str, after: str) -> list:
    pages = r53.get_paginator("list_hosted_zone_change_batches").paginate(
        HostedZoneId=zone_id, SubmittedAfter=after
    )
    return [s["ChangeId"] for page in pages for s in page["ChangeBatchSummaries"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change history window that starts before the zone's RetentionStartsAt is refused with
    InvalidInput naming the earliest allowed time, while a window starting at RetentionStartsAt
    lists the zone's creation batch.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-retain-').lower()}.example."

    created = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "retention start", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), f"zone id {zone_id!r}"
    change = re.fullmatch(r"/change/([A-Z0-9]+)", created["ChangeInfo"]["Id"])
    assert change, f"creation change id {created['ChangeInfo']['Id']!r}"
    creation_id = change.group(1)

    history = r53.get_hosted_zone(Id=zone_id)["HostedZone"].get("Features", {}).get("ChangeHistory", {})
    assert history.get("Status") == "ENABLED", f"ChangeHistory on an ADVANCED zone {history!r}"
    start = history["RetentionStartsAt"]

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60.0)))
    while True:
        at_start = _listed_ids(r53, zone_id, _iso(start))
        if at_start:
            break
        assert time.monotonic() < deadline, "the creation batch never listed from RetentionStartsAt"
        time.sleep(2)
    assert at_start == [creation_id], f"batches listed from RetentionStartsAt {at_start!r}"

    too_early = start - timedelta(milliseconds=1)
    code, msg = _refusal(
        lambda: r53.list_hosted_zone_change_batches(HostedZoneId=zone_id, SubmittedAfter=_iso(too_early))
    )
    utc_start = start.astimezone(timezone.utc)
    earliest = f"{utc_start:%Y-%m-%dT%H:%M:%S}.{utc_start.microsecond // 1000:03d}Z"
    assert code == "InvalidInput", f"a window from before RetentionStartsAt gave {code!r}: {msg!r}"
    assert msg == f"SubmittedAfter is earlier than the earliest retained change history ({earliest}).", (
        f"InvalidInput message {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
