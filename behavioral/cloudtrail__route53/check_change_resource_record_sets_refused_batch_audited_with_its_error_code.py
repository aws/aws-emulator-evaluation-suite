"""change-resource-record-sets-refused-batch-audited-with-its-error-code."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-resource-record-sets-refused-batch-audited-with-its-error-code"
GROUP = "eventing"
SERVICES = ["cloudtrail", "route53"]

# Route 53 is a global service: its management events are filed in us-east-1.
_EVENT_REGION = "us-east-1"
# CloudTrail delivers an event in about 5 minutes on average; this bounds the wait for two.
_TRAIL_BUDGET_S = 900.0
_CHANGE_BUDGET_S = 180.0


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _txt(name: str, value: str) -> dict:
    return {"Name": name, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": f'"{value}"'}]}


def _wait_insync(r53, change_id: str) -> None:
    deadline = time.monotonic() + _CHANGE_BUDGET_S
    while True:
        status = r53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"change still {status!r} after {_CHANGE_BUDGET_S:.0f}s")
        time.sleep(2)


def _zone_events(ct, start, zone_short: str) -> list:
    """Every ChangeResourceRecordSets record since ``start`` that names the zone."""
    out, token = [], None
    for _ in range(40):
        kw = {
            "LookupAttributes": [{"AttributeKey": "EventName",
                                  "AttributeValue": "ChangeResourceRecordSets"}],
            "StartTime": start,
        }
        if token:
            kw["NextToken"] = token
        page = ct.lookup_events(**kw)
        for ev in page["Events"]:
            rec = json.loads(ev["CloudTrailEvent"])
            if (rec.get("requestParameters") or {}).get("hostedZoneId") == zone_short:
                out.append(rec)
        token = page.get("NextToken")
        if not token:
            break
    return out


@tags("axis:rejection", "cap:c1", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A ChangeResourceRecordSets batch refused as InvalidChangeBatch is audited with that errorCode
    and no responseElements; the accepted batch is audited with the ChangeId and status it returned.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/logging-using-cloudtrail.html
    """
    r53 = ctx.client("route53")
    ct = ctx.client("cloudtrail", region=_EVENT_REGION)
    zone_name = f"{ctx.unique_name('sim2real-xsvc-r53trail-')}.test."
    kept = f"kept.{zone_name}"
    ghost = f"ghost.{zone_name}"

    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    zone = r53.create_hosted_zone(
        Name=zone_name, CallerReference=zone_name,
        HostedZoneConfig={"Comment": "sim2real audit zone", "PrivateZone": False},
    )["HostedZone"]
    zone_id = zone["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    zone_short = zone_id.rsplit("/", 1)[-1]
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_short,
                                 AddTags=[{"Key": "sim2real", "Value": zone_name}])

    # Positive control: an accepted batch.
    record = _txt(kept, "audited")
    accepted = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": record}]},
    )["ChangeInfo"]
    ctx.on_cleanup(_teardown(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": record}]},
    ), "InvalidChangeBatch"))
    _wait_insync(r53, accepted["Id"])

    # The refused batch deletes a record set that never existed.
    got = _refusal(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": _txt(ghost, "none")}]},
    ))
    want = ("InvalidChangeBatch",
            f"[Tried to delete resource record set [name='{ghost}', type='TXT'] "
            f"but it was not found]")
    assert got == want, f"refusal {got!r}, expected {want!r}"
    names = sorted((r["Name"], r["Type"]) for r in r53.get_paginator(
        "list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for r in r["ResourceRecordSets"])
    assert names == sorted([(zone_name, "NS"), (zone_name, "SOA"), (kept, "TXT")]), (
        f"zone records after the refusal {names!r}"
    )

    deadline = time.monotonic() + _TRAIL_BUDGET_S
    while True:
        recs = _zone_events(ct, start, zone_short)
        ok = [r for r in recs if "errorCode" not in r]
        bad = [r for r in recs if "errorCode" in r]
        if ok and bad:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {_TRAIL_BUDGET_S:.0f}s CloudTrail holds {len(ok)} accepted and "
                f"{len(bad)} refused ChangeResourceRecordSets record(s) for the zone"
            )
        time.sleep(2)

    assert (len(ok), len(bad)) == (1, 1), f"records for the zone: {recs!r}"
    good, refused = ok[0], bad[0]
    for rec in (good, refused):
        got = (rec.get("eventSource"), rec.get("eventName"), rec.get("readOnly"),
               rec.get("awsRegion"), rec.get("recipientAccountId"))
        assert got == ("route53.amazonaws.com", "ChangeResourceRecordSets", False,
                       _EVENT_REGION, ctx.account), f"record header {got!r}"
    info = (good.get("responseElements") or {}).get("changeInfo") or {}
    assert (info.get("id"), info.get("status")) == (accepted["Id"], accepted["Status"]), (
        f"accepted record's changeInfo {info!r}, the call returned {accepted!r}"
    )
    got = (refused.get("errorCode"), refused.get("errorMessage"),
           refused.get("responseElements"))
    assert got == (want[0], want[1], None), f"refused record {got!r}"
    sent = refused["requestParameters"]["changeBatch"]["changes"]
    assert [(c.get("action"), c["resourceRecordSet"].get("name")) for c in sent] == [
        ("DELETE", ghost)], f"refused record's change batch {sent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
