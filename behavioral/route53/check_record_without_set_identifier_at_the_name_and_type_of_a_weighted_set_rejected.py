"""record-without-set-identifier-at-the-name-and-type-of-a-weighted-set-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "record-without-set-identifier-at-the-name-and-type-of-a-weighted-set-rejected"
GROUP = "routing-policy-identity"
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


def _clear_zone(r53, zone_id: str, apex: str) -> None:
    """Delete what the check wrote into the zone, then the zone."""
    doomed = [
        {"Action": "DELETE", "ResourceRecordSet": rrset}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
    ]
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _a(name: str, address: str, **routing) -> dict:
    return {"Name": name, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": address}], **routing}


def _write(r53, zone_id: str, changes: list[dict]) -> None:
    sent = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=sent["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _sets_at(r53, zone_id: str, name: str, rtype: str) -> list[tuple[str | None, int | None, list[str]]]:
    """Record sets at ``name`` and ``rtype`` as (SetIdentifier, Weight, values), sorted."""
    rows = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(
            HostedZoneId=zone_id, StartRecordName=name, StartRecordType=rtype):
        batch = page["ResourceRecordSets"]
        for rrset in batch:
            if rrset["Name"] == name and rrset["Type"] == rtype:
                rows.append((rrset.get("SetIdentifier"), rrset.get("Weight"),
                             sorted(v["Value"] for v in rrset.get("ResourceRecords", []))))
        if batch and (batch[-1]["Name"], batch[-1]["Type"]) != (name, rtype):
            break
    return sorted(rows, key=repr)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the change batch was expected to be refused but was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Record sets sharing a name and type must each carry a SetIdentifier: a plain record beside a
    weighted set, or a weighted record beside a plain one, is refused and the zone is unchanged.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ResourceRecordSet.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-setid").lower()
    apex = f"{label}.example.net."
    zone_id = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _clear_zone(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), f"the new zone has id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.rsplit("/", 1)[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    pool = f"pool.{apex}"
    plain = f"plain.{apex}"
    _write(r53, zone_id, [
        {"Action": "CREATE", "ResourceRecordSet": _a(pool, "192.0.2.11", SetIdentifier="left", Weight=40)},
        {"Action": "CREATE", "ResourceRecordSet": _a(pool, "192.0.2.12", SetIdentifier="right", Weight=60)},
        {"Action": "CREATE", "ResourceRecordSet": _a(plain, "192.0.2.21")},
    ])
    weighted = [("left", 40, ["192.0.2.11"]), ("right", 60, ["192.0.2.12"])]
    assert _sets_at(r53, zone_id, pool, "A") == weighted, "the two weighted siblings did not list as sent"

    # The legal neighbour: the same name with another type needs no SetIdentifier.
    _write(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": {
        "Name": pool, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": '"beside"'}]}}])
    beside = _sets_at(r53, zone_id, pool, "TXT")
    assert beside == [(None, None, ['"beside"'])], f"the plain TXT at the weighted name lists as {beside!r}"

    got = _refusal(lambda: r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": _a(pool, "192.0.2.13")}]}))
    want = ("InvalidChangeBatch",
            f"[RRSet with DNS name {pool}, type A cannot be created as other RRSets exist with the "
            "same name and type.]")
    assert got == want, f"a plain A beside the weighted set was answered {got!r}, expected {want!r}"
    after = _sets_at(r53, zone_id, pool, "A")
    assert after == weighted, f"after the refusal the weighted name lists {after!r}"

    got = _refusal(lambda: r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": _a(plain, "192.0.2.22", SetIdentifier="extra", Weight=10)}]}))
    want = ("InvalidChangeBatch",
            f"[RRSet with DNS name {plain}, type A, SetIdentifier extra cannot be created as a "
            "non-weighted set exists with the same name and type.]")
    assert got == want, f"a weighted A beside the plain record was answered {got!r}, expected {want!r}"
    after = _sets_at(r53, zone_id, plain, "A")
    assert after == [(None, None, ["192.0.2.21"])], f"after the refusal the plain name lists {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
