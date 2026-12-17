"""hosted-zone-delete-rejected-while-a-reserved-name-protection-remains."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-zone-delete-rejected-while-a-reserved-name-protection-remains"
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


def _listed(r53, zone_id: str) -> list:
    out, kwargs = [], {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_set_protections(**kwargs)
        out.extend((p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _unprotect_all(r53, zone_id: str) -> None:
    keys = [{"RecordName": n, "RecordType": t} for n, t in _listed(r53, zone_id)]
    if keys:
        r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A hosted zone holding only a protection on a name with no records cannot be deleted; the zone and
    the protection survive the refusal, and once the protection is deleted the same delete succeeds.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-behav-rpz").lower().replace("_", "-") + ".example.test."

    zone = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    ctx.on_cleanup(_teardown(lambda z=zone_id: _unprotect_all(r53, z), "NoSuchHostedZone"))
    assert zone["HostedZone"]["Id"].startswith("/hostedzone/") and zone_id.isalnum(), (
        f"hosted zone id has an unexpected shape: {zone['HostedZone']['Id']!r}"
    )

    placeholder = f"later.{apex}"
    r53.create_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=[{"RecordName": placeholder, "RecordType": "CNAME"}]
    )
    assert _listed(r53, zone_id) == [(placeholder, "CNAME")], _listed(r53, zone_id)
    names = {s["Name"] for s in r53.list_resource_record_sets(HostedZoneId=zone_id)["ResourceRecordSets"]}
    assert names == {apex}, f"a reserved name must not appear as a record; record names: {sorted(names)!r}"

    got = _refusal(lambda: r53.delete_hosted_zone(Id=zone_id))
    expected = (
        "HostedZoneInUse",
        f"Hosted Zone HostedZoneId:{zone_id} has resource record set protections. All resource record set "
        "protections need to be deleted (DeleteResourceRecordSetProtections) before deleting hosted zone.",
    )
    assert got == expected, f"DeleteHostedZone with a protection left: expected {expected!r}, got {got!r}"

    survived = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    assert survived["Name"] == apex, f"zone after the refused delete: {survived!r}"
    assert _listed(r53, zone_id) == [(placeholder, "CNAME")], _listed(r53, zone_id)

    r53.delete_resource_record_set_protections(
        HostedZoneId=zone_id, Protections=[{"RecordName": placeholder, "RecordType": "CNAME"}]
    )
    assert _listed(r53, zone_id) == [], _listed(r53, zone_id)

    r53.delete_hosted_zone(Id=zone_id)
    got = _refusal(lambda: r53.get_hosted_zone(Id=zone_id))
    assert got == ("NoSuchHostedZone", f"No hosted zone found with ID: {zone_id}"), (
        f"reading the deleted zone: {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
