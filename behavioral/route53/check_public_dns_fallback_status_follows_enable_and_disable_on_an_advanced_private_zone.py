"""public-dns-fallback-status-follows-enable-and-disable-on-an-advanced-private-zone."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "public-dns-fallback-status-follows-enable-and-disable-on-an-advanced-private-zone"
GROUP = "public-dns-fallback"
SERVICES = ["route53"]


def _refusal_of(call):
    """(Code, Message) that ``call`` is refused with; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"Route 53 accepted what it should refuse: {reply!r}")


def _fallback(r53, zone_id):
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    return zone["Config"]["HostedZoneTier"], zone["Features"].get("PublicDNSFallbackStatus")


def _await_fallback(r53, zone_id, status, budget_s=240.0):
    """Poll GetHostedZone until PublicDNSFallbackStatus reads ``status``."""
    deadline = time.monotonic() + budget_s
    while True:
        view = _fallback(r53, zone_id)
        if view[1] == status:
            return view
        assert time.monotonic() < deadline, f"fallback status never reached {status}; last {view!r}"
        time.sleep(2)


def _await_tier(r53, zone_id, tier, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        view = _fallback(r53, zone_id)
        if view[0] == tier:
            return view
        assert time.monotonic() < deadline, f"tier never reached {tier}; last {view!r}"
        time.sleep(2)


def _delete_vpc(ec2, vpc_id):
    """Delete the VPC, waiting out the zone association that a zone delete releases."""
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(2 ** min(attempt, 4))


def _delete_zone(r53, zone_id):
    try:
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A private zone reports PublicDNSFallbackStatus DISABLED, refuses fallback on STANDARD, reaches
    ENABLED once enabled on ADVANCED, blocks the move back to STANDARD while on, and returns to DISABLED.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zone-private-public-dns-fallback.html
    """
    r53 = ctx.client("route53")
    ec2 = ctx.client("ec2")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": ctx.unique_name("sim2real-pdf")}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.47.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _delete_vpc(ec2, v))
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    apex = f"{ctx.unique_name('sim2real-pdf')}.example."
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()),
        VPC={"VPCRegion": ctx.region, "VPCId": vpc_id},
        HostedZoneConfig={"Comment": "sim2real public dns fallback", "PrivateZone": True},
    )
    zone_id = made["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(lambda z=zone_id: _delete_zone(r53, z))
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=made["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})

    view = _fallback(r53, zone_id)
    assert view == ("STANDARD", "DISABLED"), f"a new private zone reads (tier, fallback) {view!r}"

    got = _refusal_of(lambda: r53.update_hosted_zone_features(HostedZoneId=zone_id, EnablePublicDNSFallback=True))
    want = ("InvalidInput", "Public DNS Fallback is not available for tier STANDARD")
    assert got == want, f"enabling fallback on a STANDARD zone gave {got!r}, expected {want!r}"
    view = _fallback(r53, zone_id)
    assert view == ("STANDARD", "DISABLED"), f"after the refused enable (tier, fallback) {view!r}"

    r53.update_hosted_zone_tier(HostedZoneId=zone_id, HostedZoneTier="ADVANCED")
    view = _await_tier(r53, zone_id, "ADVANCED")
    assert view[1] == "DISABLED", f"moving to ADVANCED changed fallback to {view[1]!r}"

    r53.update_hosted_zone_features(HostedZoneId=zone_id, EnablePublicDNSFallback=True)
    view = _await_fallback(r53, zone_id, "ENABLED")

    got = _refusal_of(lambda: r53.update_hosted_zone_tier(HostedZoneId=zone_id, HostedZoneTier="STANDARD"))
    want = ("InvalidInput", f"Hosted zone {zone_id} cannot change tier while Public DNS Fallback "
            "is still enabled. Disable it before changing the tier.")
    assert got == want, f"moving to STANDARD with fallback on gave {got!r}, expected {want!r}"
    view = _fallback(r53, zone_id)
    assert view == ("ADVANCED", "ENABLED"), f"after the refused downgrade (tier, fallback) {view!r}"

    r53.update_hosted_zone_features(HostedZoneId=zone_id, EnablePublicDNSFallback=False)
    view = _await_fallback(r53, zone_id, "DISABLED")
    assert view[0] == "ADVANCED", f"disabling fallback changed the tier to {view[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
