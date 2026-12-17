"""change-batches-filtered-by-submitted-after-and-before."""
from __future__ import annotations

import datetime as dt
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batches-filtered-by-submitted-after-and-before"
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
    """Remove the records this zone gained, then the zone itself."""
    gone = [
        {"Action": "DELETE", "ResourceRecordSet": rr}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
        if rr["Name"] != apex
    ]
    if gone:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": gone})
    r53.delete_hosted_zone(Id=zone_id)


def _stamp(moment: dt.datetime) -> str:
    """ISO 8601 in UTC with milliseconds, the form the time bounds accept."""
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _between(a: dt.datetime, b: dt.datetime) -> dt.datetime:
    return a + (b - a) / 2


def _ids(r53, zone_id: str, **query) -> list:
    """Change ids of every batch the query lists, across pages, in the order returned."""
    found = []
    for page in r53.get_paginator("list_hosted_zone_change_batches").paginate(
        HostedZoneId=zone_id, **query
    ):
        found += [s["ChangeId"] for s in page["ChangeBatchSummaries"]]
    return found


def _txt(name: str, text: str) -> dict:
    return {"Name": name, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": f'"{text}"'}]}


def _fail(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected InvalidInput, the request succeeded: {got!r}")


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListHostedZoneChangeBatches returns only the batches submitted inside the SubmittedAfter and
    SubmittedBefore window, newest first by default; a SubmittedAfter before the zone's
    RetentionStartsAt is refused with InvalidInput.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-histwin-').lower()}.example.net."

    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real change window", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _retire_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    assert zone_id.startswith("/hostedzone/Z"), f"HostedZone.Id shape {zone_id[:13]!r}"
    created = zone["ChangeInfo"]["Id"]
    assert created.startswith("/change/C"), f"creation ChangeInfo.Id shape {created[:9]!r}"
    origin = created.rsplit("/", 1)[-1]

    sent = []
    for label in ("first", "second", "third"):
        reply = r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "CREATE",
                                      "ResourceRecordSet": _txt(f"{label}.{apex}", label)}]},
        )
        change = reply["ChangeInfo"]["Id"]
        assert change.startswith("/change/C"), f"ChangeInfo.Id {change!r}"
        sent.append(change.rsplit("/", 1)[-1])

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60.0)))
    while True:
        listed = []
        for page in r53.get_paginator("list_hosted_zone_change_batches").paginate(
            HostedZoneId=zone_id, SortOrder="ASCENDING"
        ):
            listed += page["ChangeBatchSummaries"]
        if [s["ChangeId"] for s in listed] == [origin, *sent]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"history never listed creation plus three batches: {listed!r}")
        time.sleep(2)

    when = {s["ChangeId"]: s["SubmittedAt"] for s in listed}
    times = [when[c] for c in sent]
    assert when[origin] < times[0] < times[1] < times[2], f"SubmittedAt values {times!r}"
    after_first = _stamp(_between(times[0], times[1]))
    before_third = _stamp(_between(times[1], times[2]))

    got = _ids(r53, zone_id, SubmittedAfter=after_first)
    assert got == [sent[2], sent[1]], f"after the first batch, newest first: {got!r}"
    got = _ids(r53, zone_id, SubmittedBefore=before_third, SortOrder="ASCENDING")
    assert got == [origin, sent[0], sent[1]], f"before the third batch: {got!r}"
    got = _ids(r53, zone_id, SubmittedAfter=after_first, SubmittedBefore=before_third)
    assert got == [sent[1]], f"inside both bounds only the second batch: {got!r}"

    features = r53.get_hosted_zone(Id=zone_id)["HostedZone"]["Features"]["ChangeHistory"]
    retention = features["RetentionStartsAt"]
    too_early = _stamp(retention - dt.timedelta(days=1))
    code, msg = _fail(lambda: r53.list_hosted_zone_change_batches(
        HostedZoneId=zone_id, SubmittedAfter=too_early))
    assert (code, msg) == (
        "InvalidInput",
        f"SubmittedAfter is earlier than the earliest retained change history ({_stamp(retention)}).",
    ), (
        f"SubmittedAfter a day before RetentionStartsAt gave {code!r}: {msg!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
