"""failover-geolocation-and-multivalue-records-without-set-identifier-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failover-geolocation-and-multivalue-records-without-set-identifier-rejected"
GROUP = "routing-policy-identity"
SERVICES = ["route53"]

# Each routing policy, by the member that selects it; every one needs a SetIdentifier.
_POLICIES = {
    "failover": {"Failover": "SECONDARY"},
    "geolocation": {"GeoLocation": {"ContinentCode": "EU"}},
    "multivalue": {"MultiValueAnswer": True},
}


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


def _purge(r53, zone_id: str, apex: str) -> None:
    """Delete the zone's record sets other than the apex NS and SOA, then the zone."""
    doomed = [
        {"Action": "DELETE", "ResourceRecordSet": rrset}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
    ]
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _names(r53, zone_id: str) -> dict[str, set[str | None]]:
    """{record name: set of SetIdentifiers} for every A record set in the zone."""
    seen: dict[str, set[str | None]] = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Type"] == "A":
                seen.setdefault(rrset["Name"], set()).add(rrset.get("SetIdentifier"))
    return seen


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the change batch was expected to be refused but was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A failover, geolocation or multivalue answer record is accepted with a SetIdentifier and
    refused without one, naming the missing field, and the refused name stays absent.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ResourceRecordSet.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-noid").lower()
    apex = f"{label}.example.net."
    zone_id = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _purge(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), f"the new zone has id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.rsplit("/", 1)[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    for policy, member in _POLICIES.items():
        kept = f"{policy}-kept.{apex}"
        sent = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
            {"Action": "CREATE", "ResourceRecordSet": {
                "Name": kept, "Type": "A", "TTL": 60, "SetIdentifier": f"{policy}-one",
                "ResourceRecords": [{"Value": "198.51.100.7"}], **member}}]})
        r53.get_waiter("resource_record_sets_changed").wait(
            Id=sent["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

        bare = f"{policy}-bare.{apex}"
        got = _refusal(lambda n=bare, m=member: r53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": {
                "Name": n, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "198.51.100.8"}], **m}}]}))
        want = ("InvalidInput", (
            f"Invalid request: Missing field 'SetIdentifier' in Change with "
            f"[Action=CREATE, Name={bare}, Type=A, SetIdentifier=null]"))
        assert got == want, f"the {policy} record without a SetIdentifier was answered {got!r}, expected {want!r}"

    listed = _names(r53, zone_id)
    expected = {f"{p}-kept.{apex}": {f"{p}-one"} for p in _POLICIES}
    assert listed == expected, f"the zone's A record sets are {listed!r}, expected only {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
