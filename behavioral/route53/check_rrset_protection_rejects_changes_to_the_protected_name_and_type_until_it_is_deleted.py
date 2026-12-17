"""rrset-protection-rejects-changes-to-the-protected-name-and-type-until-it-is-deleted."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protection-rejects-changes-to-the-protected-name-and-type-until-it-is-deleted"
GROUP = "record-protection"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _txt(name: str, value: str, action: str) -> dict:
    return {
        "Action": action,
        "ResourceRecordSet": {
            "Name": name,
            "Type": "TXT",
            "TTL": 60,
            "ResourceRecords": [{"Value": f'"{value}"'}],
        },
    }


def _submit(r53, zone_id: str, changes: list) -> None:
    """ChangeResourceRecordSets, backing off only on PriorRequestNotComplete (bounded)."""
    for attempt in range(6):
        try:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PriorRequestNotComplete" or attempt == 5:
                raise
            time.sleep(1.0 * (2**attempt))


def _values(r53, zone_id: str, name: str, rtype: str) -> list:
    """Values of the ``rtype`` set at ``name`` (empty when there is none), read through ListResourceRecordSets."""
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType=rtype, MaxItems="1"
    )
    for rrset in page["ResourceRecordSets"]:
        if rrset["Name"] == name and rrset["Type"] == rtype:
            return [r["Value"] for r in rrset["ResourceRecords"]]
    return []


def _txt_values(r53, zone_id: str, name: str) -> list:
    return _values(r53, zone_id, name, "TXT")


def _protections(r53, zone_id: str) -> list:
    out, kwargs = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_set_protections(**kwargs)
        out.extend(page["ResourceRecordSetProtections"])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _empty_zone(r53, zone_id: str) -> None:
    """Remove every protection and every non-apex record set so the zone can be deleted."""
    keys = [{"RecordName": p["RecordName"], "RecordType": p["RecordType"]} for p in _protections(r53, zone_id)]
    if keys:
        r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys)
    sets = r53.list_resource_record_sets(HostedZoneId=zone_id)["ResourceRecordSets"]
    doomed = [{"Action": "DELETE", "ResourceRecordSet": s} for s in sets if s["Type"] not in ("NS", "SOA")]
    if doomed:
        _submit(r53, zone_id, doomed)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """While a protection exists for a name and type, every change to it is refused and the whole batch
    is withheld, while another type at the same name still changes; a reserved name cannot be created;
    deleting the protection lets the same change through.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-behav-rp").lower().replace("_", "-") + ".example.test."

    zone = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    ctx.on_cleanup(_teardown(lambda z=zone_id: _empty_zone(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone["HostedZone"]["Id"]), (
        f"hosted zone id has an unexpected shape: {zone['HostedZone']['Id']!r}"
    )
    assert zone["HostedZone"]["Name"] == apex, f"zone name {zone['HostedZone']['Name']!r} != {apex!r}"

    guarded = f"guarded.{apex}"
    reserved = f"reserved.{apex}"
    free = f"free.{apex}"
    note = "held for the release window"

    _submit(r53, zone_id, [_txt(guarded, "original", "CREATE")])
    assert _txt_values(r53, zone_id, guarded) == ['"original"'], _txt_values(r53, zone_id, guarded)

    r53.create_resource_record_set_protections(
        HostedZoneId=zone_id,
        Protections=[
            {"RecordName": guarded, "RecordType": "TXT", "Comment": note},
            {"RecordName": reserved, "RecordType": "TXT"},
        ],
    )
    listed = {(p["RecordName"], p["RecordType"]): p.get("Comment") for p in _protections(r53, zone_id)}
    assert listed == {(guarded, "TXT"): note, (reserved, "TXT"): None}, f"protections listed: {listed!r}"

    # An unprotected change on its own goes through: the control for every refusal below.
    _submit(r53, zone_id, [_txt(free, "first", "CREATE")])
    assert _txt_values(r53, zone_id, free) == ['"first"'], _txt_values(r53, zone_id, free)

    guarded_msg = (
        f'RRSet with DNS name {guarded}, type TXT is protected and cannot be changed. '
        f'Protection comment: "{note}". '
        "Call DeleteResourceRecordSetProtections for this record set before changing it."
    )
    got = _refusal(lambda: _submit(r53, zone_id, [_txt(guarded, "rewritten", "UPSERT")]))
    assert got == ("InvalidChangeBatch", f"[{guarded_msg}]"), f"UPSERT of the protected set: {got!r}"

    # A batch touching the protected set is refused whole: its unprotected change is not applied.
    got = _refusal(
        lambda: _submit(r53, zone_id, [_txt(free, "second", "UPSERT"), _txt(guarded, "rewritten", "DELETE")])
    )
    assert got == ("InvalidChangeBatch", f"[{guarded_msg}]"), f"mixed batch: {got!r}"
    assert _txt_values(r53, zone_id, free) == ['"first"'], (
        f"the unprotected change of a refused batch was applied: {_txt_values(r53, zone_id, free)!r}"
    )
    assert _txt_values(r53, zone_id, guarded) == ['"original"'], _txt_values(r53, zone_id, guarded)

    reserved_msg = (
        f"RRSet with DNS name {reserved}, type TXT is protected and cannot be changed. "
        "Call DeleteResourceRecordSetProtections for this record set before changing it."
    )
    got = _refusal(lambda: _submit(r53, zone_id, [_txt(reserved, "claim", "CREATE")]))
    assert got == ("InvalidChangeBatch", f"[{reserved_msg}]"), f"CREATE at the reserved name: {got!r}"
    assert _txt_values(r53, zone_id, reserved) == [], _txt_values(r53, zone_id, reserved)

    # The protection holds the (name, type) pair, not the name: an MX set at the guarded name changes freely.
    mail = f"10 mail.{apex}"
    mx_set = {"Name": guarded, "Type": "MX", "TTL": 60, "ResourceRecords": [{"Value": mail}]}
    _submit(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": mx_set}])
    assert _values(r53, zone_id, guarded, "MX") == [mail], (
        f"MX set at the guarded name after its CREATE: {_values(r53, zone_id, guarded, 'MX')!r}"
    )
    assert _txt_values(r53, zone_id, guarded) == ['"original"'], _txt_values(r53, zone_id, guarded)

    r53.delete_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=[{"RecordName": guarded, "RecordType": "TXT"}]
    )
    remaining = [(p["RecordName"], p["RecordType"]) for p in _protections(r53, zone_id)]
    assert remaining == [(reserved, "TXT")], f"protections after deleting one: {remaining!r}"

    _submit(r53, zone_id, [_txt(guarded, "rewritten", "UPSERT")])
    assert _txt_values(r53, zone_id, guarded) == ['"rewritten"'], _txt_values(r53, zone_id, guarded)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
