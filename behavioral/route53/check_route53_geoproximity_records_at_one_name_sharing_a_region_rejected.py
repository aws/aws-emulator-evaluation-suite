"""route53-geoproximity-records-at-one-name-sharing-a-region-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route53-geoproximity-records-at-one-name-sharing-a-region-rejected"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

_TAG = "geoproximity-region-shared"
_REFUSAL_CODE = "InvalidChangeBatch"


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
    """Geoproximity records at one name need distinct locations: a second Region is stored, the
    same Region again is refused whatever its bias and leaves nothing behind.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/routing-policy-geoproximity.html
    """
    r53 = ctx.client("route53")
    far_region = "eu-central-1" if ctx.region.startswith("us-") else "us-east-1"
    zone_name = ctx.unique_name("sim2real-r53geo-").lower().replace("_", "-") + ".example.test."
    created = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=ctx.unique_name("sim2real-cr-"),
        HostedZoneConfig={"PrivateZone": False, "Comment": "geoproximity regions"},
    )
    zone_id = created["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_zone(r53, zone_id), "NoSuchHostedZone"))
    r53.change_tags_for_resource(
        ResourceType="hostedzone", ResourceId=zone_id, AddTags=[{"Key": "sim2real", "Value": _TAG}]
    )

    name = f"site.{zone_name}"
    _upsert(r53, zone_id, name, "near", {"AWSRegion": ctx.region})
    _upsert(r53, zone_id, name, "far", {"AWSRegion": far_region})
    assert _identifiers(r53, zone_id, name) == {"near", "far"}, (
        f"the records of two Regions are listed as {sorted(_identifiers(r53, zone_id, name))!r}"
    )

    got = _refusal(lambda: _upsert(r53, zone_id, name, "again", {"AWSRegion": ctx.region, "Bias": 50}))
    expected = (
        _REFUSAL_CODE,
        f"[RRSet with DNS name {name}, type A, SetIdentifier near cannot be created because a "
        "GEO_PROXIMITY RRSet with the same name, type and routing to the same or overlapping "
        "coordinates already exists. Make sure that you use each GeoProximity location with "
        "distinct coordinates (regardless of the same or different bias) only once. Note that some "
        "LocalZoneGroups and Regions have almost the same coordinates and can't be used together "
        "in the same rule.]",
    )
    assert got == expected, f"refused with {got!r}, expected {expected!r}"
    assert _identifiers(r53, zone_id, name) == {"near", "far"}, (
        f"the refused record set left {sorted(_identifiers(r53, zone_id, name))!r} at {name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
