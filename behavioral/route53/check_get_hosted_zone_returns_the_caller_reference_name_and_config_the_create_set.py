"""get-hosted-zone-returns-the-caller-reference-name-and-config-the-create-set."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-hosted-zone-returns-the-caller-reference-name-and-config-the-create-set"
GROUP = "hosted-zone"
SERVICES = ["route53"]

_ZONE_ID = re.compile(r"^/hostedzone/Z[A-Z0-9]+$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetHostedZone and ListHostedZonesByName return the CallerReference, the name as a fully
    qualified domain and the comment the CreateHostedZone request set, for a public zone.
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-hzr-")
    name = f"{label}.zones.test"
    caller_reference = f"{label}-ref"
    comment = f"zone created for {label}"

    created = r53.create_hosted_zone(
        Name=name, CallerReference=caller_reference,
        HostedZoneConfig={"Comment": comment, "PrivateZone": False},
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda zid=zone_id: r53.delete_hosted_zone(Id=zid), "NoSuchHostedZone"))
    assert _ZONE_ID.match(zone_id), f"hosted zone id has an unexpected shape: {zone_id!r}"
    r53.change_tags_for_resource(
        ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
        AddTags=[{"Key": "sim2real", "Value": CHECK}],
    )

    expected = {
        "Id": zone_id,
        "Name": f"{name}.",
        "CallerReference": caller_reference,
        "Comment": comment,
        "PrivateZone": False,
    }

    def project(zone: dict) -> dict:
        assert "Config" in zone, f"a hosted zone read carried no Config: {sorted(zone)!r}"
        config = zone["Config"]
        return {
            "Id": zone.get("Id"),
            "Name": zone.get("Name"),
            "CallerReference": zone.get("CallerReference"),
            "Comment": config.get("Comment"),
            "PrivateZone": config.get("PrivateZone"),
        }

    got = r53.get_hosted_zone(Id=zone_id)
    assert project(got["HostedZone"]) == expected, (
        f"GetHostedZone returned {project(got['HostedZone'])!r}, the create set {expected!r}"
    )
    assert got["HostedZone"]["ResourceRecordSetCount"] == 2, (
        f"a new public zone holds {got['HostedZone']['ResourceRecordSetCount']!r} record sets, not its NS and SOA"
    )
    assert "VPCs" not in got, f"a public zone reported VPC associations: {got.get('VPCs')!r}"

    by_name = r53.list_hosted_zones_by_name(DNSName=name, MaxItems="1")
    listed = by_name["HostedZones"]
    assert len(listed) == 1 and listed[0]["Id"] == zone_id, (
        f"ListHostedZonesByName starting at the zone's name returned {[z['Id'] == zone_id for z in listed]!r}"
    )
    assert project(listed[0]) == expected, (
        f"ListHostedZonesByName returned {project(listed[0])!r}, the create set {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
