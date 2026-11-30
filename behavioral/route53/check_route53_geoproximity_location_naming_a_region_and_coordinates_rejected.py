"""route53-geoproximity-location-naming-a-region-and-coordinates-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-geoproximity-location-naming-a-region-and-coordinates-rejected"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

_TAG = "geoproximity-location-exclusive"
_REFUSAL_CODE = "InvalidInput"


def _teardown(undo, *not_found):
    """A cleanup that returns only on the resource's own not-found codes and raises the rest."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_zone(r53, zone_id):
    """Delete every record set but the apex NS and SOA, then the zone."""
    doomed = [
        {"Action": "DELETE", "ResourceRecordSet": rs}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rs in page["ResourceRecordSets"]
        if rs["Type"] not in ("NS", "SOA")
    ]
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _upsert(r53, zone_id, name, identifier, location):
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {
                    "Action": "CREATE",
                    "ResourceRecordSet": {
                        "Name": name,
                        "Type": "A",
                        "SetIdentifier": identifier,
                        "TTL": 60,
                        "ResourceRecords": [{"Value": "192.0.2.10"}],
                        "GeoProximityLocation": location,
                    },
                }
            ]
        },
    )


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _identifiers(r53, zone_id, name):
    return {
        rs["SetIdentifier"]
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rs in page["ResourceRecordSets"]
        if rs["Type"] == "A" and rs["Name"].rstrip(".").lower() == name.rstrip(".")
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A geoproximity location names one of a Region or coordinates: either alone is stored, both
    in one record set are refused and leave nothing behind.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_GeoProximityLocation.html
    """
    r53 = ctx.client("route53")
    zone_name = ctx.unique_name("sim2real-r53geo-").lower().replace("_", "-") + ".example.test."
    created = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=ctx.unique_name("sim2real-cr-"),
        HostedZoneConfig={"PrivateZone": False, "Comment": "geoproximity location"},
    )
    zone_id = created["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_zone(r53, zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(
        ResourceType="hostedzone", ResourceId=zone_id, AddTags=[{"Key": "sim2real", "Value": _TAG}]
    )

    name = f"site.{zone_name}"
    region = {"AWSRegion": ctx.region}
    coordinates = {"Coordinates": {"Latitude": "47.60", "Longitude": "-122.33"}}
    _upsert(r53, zone_id, name, "by-region", region)
    _upsert(r53, zone_id, name, "by-coordinates", coordinates)
    assert _identifiers(r53, zone_id, name) == {"by-region", "by-coordinates"}, (
        f"the legal records are listed as {sorted(_identifiers(r53, zone_id, name))!r}"
    )

    both = {"AWSRegion": ctx.region, **coordinates}
    got = _refusal(lambda: _upsert(r53, zone_id, name, "by-both", both))
    expected = (
        _REFUSAL_CODE,
        "Invalid request: Expected exactly one of [AWSRegion, LocalZoneGroup, or at least one of "
        "[Coordinates, or all of [Latitude, and Longitude]]], but found more than one in Change "
        f"with [Action=CREATE, Name={name}, Type=A, SetIdentifier=by-both]",
    )
    assert got == expected, f"refused with {got!r}, expected {expected!r}"
    assert _identifiers(r53, zone_id, name) == {"by-region", "by-coordinates"}, (
        f"the refused record set left {sorted(_identifiers(r53, zone_id, name))!r} at {name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
