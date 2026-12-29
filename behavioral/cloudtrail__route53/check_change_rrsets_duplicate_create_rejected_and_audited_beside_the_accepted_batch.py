"""change-rrsets-duplicate-create-rejected-and-audited-beside-the-accepted-batch."""
from __future__ import annotations

import datetime
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-rrsets-duplicate-create-rejected-and-audited-beside-the-accepted-batch"
GROUP = "eventing"
SERVICES = ["cloudtrail", "route53"]

# Route 53 is global; CloudTrail files its management events in us-east-1.
_TRAIL_REGION = "us-east-1"
# CloudTrail delivers a management event in about 5 minutes on average; this bounds that wait.
_DELIVERY_BUDGET_S = 900.0
_INSYNC_BUDGET_S = 180.0
_CHANGE = re.compile(r"/change/C[A-Z0-9]{1,31}")
_HOSTED_ZONE_ID = re.compile(r"Z[A-Z0-9]{1,31}")


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The ``(code, message)`` ``fn()`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _bounded(ctx, want_s):
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(5.0, min(want_s, left - 60.0))


def _empty_and_delete(r53, zone_id, apex):
    """Delete every record set the check added, then the hosted zone."""
    extra = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        extra += [
            {"Action": "DELETE", "ResourceRecordSet": rrset}
            for rrset in page["ResourceRecordSets"]
            if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
        ]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": extra})
    r53.delete_hosted_zone(Id=zone_id)


def _zone_records(r53, zone_id, apex):
    """``{(name, type): sorted values}`` for every record set but the apex NS and SOA."""
    found = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA")):
                found[(rrset["Name"], rrset["Type"])] = sorted(
                    v["Value"] for v in rrset.get("ResourceRecords", []))
    return found

def _until_zone(ctx, r53, zone_id, apex, want, when):
    """Poll the zone's record sets until they equal ``want``; raise with the last read if not."""
    deadline = time.monotonic() + _bounded(ctx, 60.0)
    while True:
        seen = _zone_records(r53, zone_id, apex)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"zone record sets {when} are {seen!r}, expected {want!r}")
        time.sleep(2.0)


def _audited_changes(ct, since, zone_id, deadline):
    """Every ChangeResourceRecordSets record since ``since`` whose request names the zone."""
    found, token = [], None
    while time.monotonic() < deadline:
        kwargs = {
            "LookupAttributes": [{"AttributeKey": "EventName",
                                  "AttributeValue": "ChangeResourceRecordSets"}],
            "StartTime": since,
        }
        if token:
            kwargs["NextToken"] = token
        page = ct.lookup_events(**kwargs)
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if (record.get("requestParameters") or {}).get("hostedZoneId") == zone_id:
                found.append(record)
        token = page.get("NextToken")
        if not token:
            break
    return found


def _sent_form(change):
    """A submitted change reduced to what its audit record must repeat."""
    rrset = change["ResourceRecordSet"]
    return (change["Action"], rrset["Name"], rrset["Type"], rrset["TTL"],
            sorted(v["Value"] for v in rrset["ResourceRecords"]))


def _audited_form(change):
    rrset = change.get("resourceRecordSet") or {}
    return (change.get("action"), rrset.get("name"), rrset.get("type"), rrset.get("tTL"),
            sorted(v.get("value") for v in rrset.get("resourceRecords") or []))


@tags("axis:rejection", "cap:c2", "concern:eventing", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A CREATE of a TXT record that exists is refused as InvalidChangeBatch and audited with that
    error and no change info, while the accepted batch is audited with its comment, every change as
    sent and the change info the call returned, kept as submitted once GetChange reports INSYNC.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/logging-using-cloudtrail.html
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    ct = ctx.client("cloudtrail", region=_TRAIL_REGION)

    apex = ctx.unique_name("sim2real-xsvc-r53aud-").lower() + ".example.org."
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
    hosted = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real-xsvc audited batch"},
    )["HostedZone"]
    zone_id = hosted["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(r53, zone_id, apex), "NoSuchHostedZone"))
    assert _HOSTED_ZONE_ID.fullmatch(zone_id), f"hosted zone id {zone_id!r} has no documented form"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    # Positive control: an accepted two-change batch with a comment.
    comment = f"audited batch {uuid.uuid4().hex[:12]}"
    note = f"note.{apex}"
    changes = [
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": f"mail.{apex}", "Type": "MX", "TTL": 600,
            "ResourceRecords": [{"Value": "10 a.example.org."}, {"Value": "20 b.example.org."}],
        }},
        {"Action": "CREATE", "ResourceRecordSet": {
            "Name": note, "Type": "TXT", "TTL": 120,
            "ResourceRecords": [{"Value": f'"{comment}"'}],
        }},
    ]
    info = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Comment": comment, "Changes": changes},
    )["ChangeInfo"]
    assert _CHANGE.fullmatch(info["Id"]), f"change id {info['Id']!r} has no documented form"
    assert info["Status"] in ("PENDING", "INSYNC"), f"change status {info['Status']!r}"
    assert info.get("Comment") == comment, f"change comment {info.get('Comment')!r}, sent {comment!r}"

    deadline = time.monotonic() + _bounded(ctx, _INSYNC_BUDGET_S)
    while True:
        later = r53.get_change(Id=info["Id"])["ChangeInfo"]
        if later["Status"] == "INSYNC":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change still {later['Status']!r} at the deadline")
        time.sleep(2.0)
    assert (later["Id"], later.get("Comment"), later["SubmittedAt"]) == (
        info["Id"], comment, info["SubmittedAt"]), f"GetChange answered {later!r} for {info!r}"
    want_zone = {(f"mail.{apex}", "MX"): ["10 a.example.org.", "20 b.example.org."],
                 (note, "TXT"): [f'"{comment}"']}
    _until_zone(ctx, r53, zone_id, apex, want_zone, "after the accepted batch")

    # The one break: CREATE of the TXT record set that now exists, with another value.
    duplicate = {"Action": "CREATE", "ResourceRecordSet": {
        "Name": note, "Type": "TXT", "TTL": 120, "ResourceRecords": [{"Value": '"second"'}],
    }}
    got = _refused(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [duplicate]}))
    expected = ("InvalidChangeBatch",
                f"[Tried to create resource record set [name='{note}', type='TXT'] "
                f"but it already exists]")
    assert got == expected, f"the duplicate CREATE gave {got!r}, expected {expected!r}"
    _until_zone(ctx, r53, zone_id, apex, want_zone, "after the refused CREATE")

    deadline = time.monotonic() + _bounded(ctx, _DELIVERY_BUDGET_S)
    pause = 2.0
    while True:
        audited = _audited_changes(ct, since, zone_id, deadline)
        accepted = [r for r in audited if "errorCode" not in r]
        refused = [r for r in audited if "errorCode" in r]
        if (accepted and refused) or time.monotonic() > deadline:
            break
        # LookupEvents allows two requests per second per account and Region: back off.
        time.sleep(pause)
        pause = min(pause * 2, 10.0)
    assert (len(accepted), len(refused)) == (1, 1), (
        f"{len(accepted)} accepted and {len(refused)} refused record(s) name the zone, expected 1 and 1"
    )
    for record in accepted + refused:
        header = (record.get("eventSource"), record.get("eventName"), record.get("eventType"),
                  record.get("readOnly"), record.get("awsRegion"), record.get("recipientAccountId"))
        assert header == ("route53.amazonaws.com", "ChangeResourceRecordSets", "AwsApiCall", False,
                          _TRAIL_REGION, ctx.account), f"audit record header {header!r}"

    bad = refused[0]
    got = (bad.get("errorCode"), bad.get("errorMessage"), bad.get("responseElements"))
    assert got == (expected[0], expected[1], None), f"refused audit record {got!r}"
    sent = [_audited_form(c) for c in (bad["requestParameters"].get("changeBatch") or {}).get(
        "changes") or []]
    assert sent == [_sent_form(duplicate)], f"refused record's changes {sent!r}"

    good = accepted[0]
    batch = good["requestParameters"].get("changeBatch") or {}
    assert batch.get("comment") == comment, f"audited batch comment {batch.get('comment')!r}"
    got = [_audited_form(c) for c in batch.get("changes") or []]
    want = [_sent_form(c) for c in changes]
    assert got == want, f"audited changes {got!r}, sent {want!r}"
    audited_info = (good.get("responseElements") or {}).get("changeInfo") or {}
    got = (audited_info.get("id"), audited_info.get("status"), audited_info.get("comment"))
    assert got == (info["Id"], info["Status"], comment), (
        f"audited change info {got!r}; the call returned {(info['Id'], info['Status'], comment)!r}"
    )
    stamp = datetime.datetime.strptime(audited_info.get("submittedAt") or "", "%Y-%m-%dT%H:%M:%SZ")
    submitted = info["SubmittedAt"].astimezone(datetime.timezone.utc).replace(tzinfo=None)
    assert stamp == submitted.replace(microsecond=0), (
        f"audited submittedAt {audited_info.get('submittedAt')!r}, the call returned {submitted}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
