"""change-history-records-each-record-change-in-submission-order."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-history-records-each-record-change-in-submission-order"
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


def _empty_and_delete_zone(r53, zone_id: str, apex: str) -> None:
    """Remove every record but the apex NS and SOA, then delete the zone."""
    doomed = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"):
                continue
            doomed.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _short(change_id: str) -> str:
    return change_id.rsplit("/", 1)[-1]


def _a_record(name: str, ttl: int, value: str) -> dict:
    return {"Name": name, "Type": "A", "TTL": ttl, "ResourceRecords": [{"Value": value}]}


def _poll(ctx, read, done, what: str):
    """Read until ``done(result)``, within the check's remaining time."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60.0)
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last answer {result!r}")
        time.sleep(2)


def _batches(r53, zone_id: str, **kwargs) -> list:
    out = []
    for page in r53.get_paginator("list_hosted_zone_change_batches").paginate(
        HostedZoneId=zone_id, **kwargs
    ):
        out.extend(page["ChangeBatchSummaries"])
    return out


def _record_changes(r53, zone_id: str, **kwargs) -> list:
    out = []
    for page in r53.get_paginator("list_resource_record_set_changes").paginate(
        HostedZoneId=zone_id, **kwargs
    ):
        out.extend(page["ResourceRecordSetChanges"])
    return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An ADVANCED zone's change history lists each record change batch in the order it was
    submitted, by the calling principal, and a record's history shows its CREATE, UPSERT and
    DELETE with the values each change wrote.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-change-history.html
    """
    r53 = ctx.client("route53")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    apex = f"{ctx.unique_name('sim2real-behav-hist-')}.test."
    www = f"www.{apex}"
    api = f"api.{apex}"

    created = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "record history", "HostedZoneTier": "ADVANCED"},
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: _empty_and_delete_zone(r53, zone_id, apex), "NoSuchHostedZone")
    )
    zone_change = _short(created["ChangeInfo"]["Id"])

    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    assert zone["Config"].get("HostedZoneTier") == "ADVANCED", f"zone config {zone['Config']!r}"
    history = zone.get("Features", {}).get("ChangeHistory", {})
    assert history.get("Status") == "ENABLED", f"ChangeHistory on an ADVANCED zone: {history!r}"

    first = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Comment": "publish www",
            "Changes": [{"Action": "CREATE", "ResourceRecordSet": _a_record(www, 300, "192.0.2.1")}],
        },
    )
    second = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [{"Action": "UPSERT", "ResourceRecordSet": _a_record(www, 60, "192.0.2.2")}]
        },
    )
    txt = {"Name": api, "Type": "TXT", "TTL": 300, "ResourceRecords": [{"Value": '"v=1"'}]}
    third = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Comment": "retire www, publish api",
            "Changes": [
                {"Action": "DELETE", "ResourceRecordSet": _a_record(www, 60, "192.0.2.2")},
                {"Action": "CREATE", "ResourceRecordSet": txt},
            ],
        },
    )
    ids = [_short(c["ChangeInfo"]["Id"]) for c in (first, second, third)]

    ascending = _poll(
        ctx,
        lambda: _batches(r53, zone_id, SortOrder="ASCENDING"),
        lambda got: len(got) >= 4,
        "four change batches listed",
    )
    got_ids = [b["ChangeId"] for b in ascending]
    assert got_ids == [zone_change, *ids], (
        f"ascending batches {got_ids!r}, expected the zone's creation then the three changes"
    )
    ops = [b["Operation"] for b in ascending]
    assert ops == ["CreateHostedZone"] + ["ChangeResourceRecordSets"] * 3, f"operations {ops!r}"
    counts = [b["ChangeCount"] for b in ascending]
    assert counts == [0, 1, 1, 2], f"ChangeCount per batch {counts!r}, expected [0, 1, 1, 2]"
    comments = [b.get("Comment") for b in ascending[1:]]
    assert comments == ["publish www", None, "retire www, publish api"], f"comments {comments!r}"
    submitters = {b.get("SubmittedBy") for b in ascending}
    assert submitters == {caller}, f"SubmittedBy values {submitters!r}, expected the caller only"

    descending = [b["ChangeId"] for b in _batches(r53, zone_id, SortOrder="DESCENDING")]
    assert descending == list(reversed(got_ids)), f"descending order {descending!r}"

    resumed = [
        b["ChangeId"]
        for b in _batches(r53, zone_id, SortOrder="ASCENDING", StartAfterChangeId=ids[0])
    ]
    assert resumed == ids[1:], f"batches after the first record change: {resumed!r}"

    www_history = _poll(
        ctx,
        lambda: _record_changes(
            r53, zone_id, RecordName=www, RecordType="A", SortOrder="ASCENDING"
        ),
        lambda got: len(got) >= 3,
        "three changes to the www A record listed",
    )
    seen = [
        (
            c["ChangeId"],
            c["Action"],
            c["ResourceRecordSet"]["TTL"],
            [r["Value"] for r in c["ResourceRecordSet"]["ResourceRecords"]],
        )
        for c in www_history
    ]
    assert seen == [
        (ids[0], "CREATE", 300, ["192.0.2.1"]),
        (ids[1], "UPSERT", 60, ["192.0.2.2"]),
        (ids[2], "DELETE", 60, ["192.0.2.2"]),
    ], f"www A history {seen!r}"
    assert all(c["ResourceRecordSet"]["Name"] == www for c in www_history), (
        f"record names in its history: {[c['ResourceRecordSet']['Name'] for c in www_history]!r}"
    )

    batch = r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=third["ChangeInfo"]["Id"])
    assert batch["ChangeBatchSummary"]["ChangeId"] == ids[2], f"summary {batch['ChangeBatchSummary']!r}"
    assert batch["ChangeBatchSummary"]["ChangeCount"] == 2, f"summary {batch['ChangeBatchSummary']!r}"
    changes = sorted(
        (c["Action"], c["ResourceRecordSet"]["Name"], c["ResourceRecordSet"]["Type"])
        for c in batch["ChangeBatch"]["Changes"]
    )
    assert changes == [("CREATE", api, "TXT"), ("DELETE", www, "A")], f"batch changes {changes!r}"
    by_short = r53.get_hosted_zone_change_batch(HostedZoneId=zone_id, ChangeId=ids[2])
    assert by_short["ChangeBatch"] == batch["ChangeBatch"], (
        f"the short id read {by_short['ChangeBatch']!r}, the prefixed one {batch['ChangeBatch']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
