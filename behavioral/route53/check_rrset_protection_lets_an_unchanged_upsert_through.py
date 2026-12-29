"""rrset-protection-lets-an-unchanged-upsert-through."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protection-lets-an-unchanged-upsert-through"
GROUP = "record-protection"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(fn):
    """(code, message) of the refusal ``fn`` raises; success raises AssertionError with the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the change was accepted where a refusal was expected: {result!r}")


def _send(r53, zone_id: str, changes: list) -> dict:
    """Submit ``changes``; PriorRequestNotComplete alone is retried, with backoff, six tries at most."""
    for attempt in range(6):
        try:
            return r53.change_resource_record_sets(
                HostedZoneId=zone_id, ChangeBatch={"Changes": changes}
            )["ChangeInfo"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PriorRequestNotComplete" or attempt == 5:
                raise
            time.sleep(1.0 * (2**attempt))
    raise AssertionError("unreachable")


def _record_sets(r53, zone_id: str) -> dict:
    """{(name, type): (ttl, values)} for each record set the check added."""
    found, kwargs = {}, {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_sets(**kwargs)
        for s in page["ResourceRecordSets"]:
            if s["Type"] not in ("NS", "SOA"):
                found[(s["Name"], s["Type"])] = (s["TTL"], sorted(r["Value"] for r in s["ResourceRecords"]))
        if not page.get("IsTruncated"):
            return found
        kwargs.update(StartRecordName=page["NextRecordName"], StartRecordType=page["NextRecordType"])


def _remove_zone(r53, zone_id: str) -> None:
    """Delete the zone's protections and added records, then the zone."""
    keys, kwargs = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_set_protections(**kwargs)
        keys += [{"RecordName": p["RecordName"], "RecordType": p["RecordType"]}
                 for p in page["ResourceRecordSetProtections"]]
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    if keys:
        r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys)
    rest = []
    kwargs = {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_sets(**kwargs)
        rest += [s for s in page["ResourceRecordSets"] if s["Type"] not in ("NS", "SOA")]
        if not page.get("IsTruncated"):
            break
        kwargs.update(StartRecordName=page["NextRecordName"], StartRecordType=page["NextRecordType"])
    if rest:
        _send(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": s} for s in rest])
    r53.delete_hosted_zone(Id=zone_id)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UPSERT identical to a protected record set is accepted and changes nothing, alone or beside an
    unprotected change that applies; an UPSERT that alters only the TTL of that set is refused.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-rpnoop-').lower().replace('_', '-')}.example.net."
    zone = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _remove_zone(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone["HostedZone"]["Id"]), f"zone id shape: {zone['HostedZone']['Id']!r}"

    mail = f"mail.{apex}"
    extra = f"extra.{apex}"
    kept = {"Name": mail, "Type": "MX", "TTL": 300, "ResourceRecords": [{"Value": f"10 mx1.{apex}"}]}
    _send(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": kept}])
    reason = f"mail routing {uuid.uuid4().hex[:8]}"
    r53.create_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=[{"RecordName": mail, "RecordType": "MX", "Comment": reason}]
    )
    expected_sets = {(mail, "MX"): (300, [f"10 mx1.{apex}"])}
    start = _record_sets(r53, zone_id)
    assert start == expected_sets, f"record sets once protected: {start!r}"

    same = _send(r53, zone_id, [{"Action": "UPSERT", "ResourceRecordSet": dict(kept)}])
    assert same["Status"] in ("PENDING", "INSYNC"), f"unchanged UPSERT status: {same['Status']!r}"
    after_same = _record_sets(r53, zone_id)
    assert after_same == expected_sets, f"record sets after the unchanged UPSERT: {after_same!r}"

    # Beside a change that applies, the unchanged UPSERT does not hold the batch back.
    added = {"Name": extra, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": '"extra"'}]}
    _send(r53, zone_id, [
        {"Action": "UPSERT", "ResourceRecordSet": dict(kept)},
        {"Action": "CREATE", "ResourceRecordSet": added},
    ])
    expected_sets[(extra, "TXT")] = (60, ['"extra"'])
    mixed = _record_sets(r53, zone_id)
    assert mixed == expected_sets, f"record sets after the mixed batch: {mixed!r}"

    retimed = dict(kept, TTL=301)
    got = _code_and_message(lambda: _send(r53, zone_id, [{"Action": "UPSERT", "ResourceRecordSet": retimed}]))
    message = (
        f"[RRSet with DNS name {mail}, type MX is protected and cannot be changed. "
        f'Protection comment: "{reason}". '
        "Call DeleteResourceRecordSetProtections for this record set before changing it.]"
    )
    assert got == ("InvalidChangeBatch", message), f"UPSERT changing only the TTL: {got!r}"
    held = _record_sets(r53, zone_id)
    assert held == expected_sets, f"record sets after the refused TTL change: {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
