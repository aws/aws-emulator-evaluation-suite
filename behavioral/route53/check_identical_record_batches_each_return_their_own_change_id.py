"""identical-record-batches-each-return-their-own-change-id."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identical-record-batches-each-return-their-own-change-id"
GROUP = "change-tracking"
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


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the batch was expected to be refused but was accepted: {result!r}")


def _submit(r53, zone_id: str, changes: list) -> dict:
    """ChangeResourceRecordSets; only PriorRequestNotComplete is retried, and a bounded number of times."""
    for attempt in range(6):
        try:
            resp = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
            return resp["ChangeInfo"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PriorRequestNotComplete" or attempt == 5:
                raise
            time.sleep(1.0 * (2**attempt))
    raise AssertionError("unreachable")


def _drop_zone(r53, zone_id: str) -> None:
    """Remove the record sets the check made, then the hosted zone."""
    sets, kwargs = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_sets(**kwargs)
        sets.extend(s for s in page["ResourceRecordSets"] if s["Type"] not in ("NS", "SOA"))
        if not page.get("IsTruncated"):
            break
        kwargs.update(StartRecordName=page["NextRecordName"], StartRecordType=page["NextRecordType"])
    if sets:
        _submit(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": s} for s in sets])
    r53.delete_hosted_zone(Id=zone_id)


def _a_set(r53, zone_id: str, name: str):
    """(TTL, values) of the A set at ``name``, or None when there is none."""
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType="A", MaxItems="1"
    )
    for s in page["ResourceRecordSets"]:
        if s["Name"] == name and s["Type"] == "A":
            return s["TTL"], sorted(r["Value"] for r in s["ResourceRecords"])
    return None


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every accepted ChangeResourceRecordSets call returns its own change id, even for a batch identical
    to one already applied; a refused batch leaves the record as the last accepted batch set it.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-chgseq-').lower().replace('_', '-')}.example.net."
    zone = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _drop_zone(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone["HostedZone"]["Id"]), f"zone id shape: {zone['HostedZone']['Id']!r}"

    host = f"host.{apex}"
    record = {"Name": host, "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "192.0.2.21"}]}
    upsert = [{"Action": "UPSERT", "ResourceRecordSet": record}]

    ids = [_submit(r53, zone_id, upsert)["Id"] for _ in range(3)]
    for change_id in ids:
        assert re.fullmatch(r"/change/[A-Z0-9]+", change_id), f"change id shape: {change_id!r}"
    assert len(set(ids)) == 3, f"three identical batches returned {len(set(ids))} distinct change ids"
    for change_id in ids:
        read = r53.get_change(Id=change_id)["ChangeInfo"]
        assert read["Id"] == change_id, f"GetChange answered for {read['Id']!r}, asked for {change_id!r}"
    held = _a_set(r53, zone_id, host)
    assert held == (300, ["192.0.2.21"]), f"A set after three identical UPSERTs: {held!r}"

    # A DELETE whose values differ from the record's is refused, and the record is left as it was.
    stale = dict(record, ResourceRecords=[{"Value": "192.0.2.22"}])
    got = _refusal(lambda: _submit(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": stale}]))
    expected = (
        "InvalidChangeBatch",
        f"[Tried to delete resource record set [name='{host}', type='A'] "
        "but the values provided do not match the current values]",
    )
    assert got == expected, f"DELETE with stale values: {got!r}"
    held = _a_set(r53, zone_id, host)
    assert held == (300, ["192.0.2.21"]), f"A set after the refused DELETE: {held!r}"

    # The DELETE carrying the current values is accepted and gets an id of its own.
    gone = _submit(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": record}])
    assert gone["Id"] not in ids, "the DELETE batch reused an earlier batch's change id"
    held = _a_set(r53, zone_id, host)
    assert held is None, f"A set after its DELETE: {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
