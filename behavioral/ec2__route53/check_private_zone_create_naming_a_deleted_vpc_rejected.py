"""private-zone-create-naming-a-deleted-vpc-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "private-zone-create-naming-a-deleted-vpc-rejected"
GROUP = "private-zones"
SERVICES = ["ec2", "route53"]

_SEEN_GONE_BUDGET_S = 180.0  # Route 53 learns of an EC2 VPC deletion a little after EC2 reports it


def _guarded(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and treats only the resource's not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _make_vpc(ctx, ec2, cidr: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-vpc-")
    made = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}],
    )
    vpc_id = made["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(_guarded(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    return vpc_id


def _vpc_gone_in_ec2(ec2, vpc_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_vpcs(VpcIds=[vpc_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcID.NotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"EC2 still describes the deleted VPC after {budget_s}s")
        time.sleep(2)


def _zone_ids_named(r53, name: str) -> list[str]:
    listed = r53.list_hosted_zones_by_name(DNSName=name, MaxItems="10")["HostedZones"]
    return [z["Id"] for z in listed if z["Name"] == name + "."]


def _route53_sees_vpc_gone(r53, vpc_id: str, region: str, budget_s: float) -> None:
    """Poll a read until Route 53 stops serving the VPC deleted in EC2."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            r53.list_hosted_zones_by_vpc(VPCId=vpc_id, VPCRegion=region)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "AccessDenied":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"Route 53 still serves the deleted VPC after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateHostedZone for a private zone naming a VPC that EC2 has deleted is refused with
    InvalidVPCId and creates no zone; the same name with a live VPC is accepted.
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    region = ctx.region

    live_vpc = _make_vpc(ctx, ec2, "10.81.0.0/16")
    doomed_vpc = _make_vpc(ctx, ec2, "10.82.0.0/16")
    assert doomed_vpc != live_vpc, "two CreateVpc calls returned the same VpcId"

    ec2.delete_vpc(VpcId=doomed_vpc)
    _vpc_gone_in_ec2(ec2, doomed_vpc, 60.0)
    _route53_sees_vpc_gone(r53, doomed_vpc, region, _SEEN_GONE_BUDGET_S)

    zone_name = ctx.unique_name("sim2real-xsvc-pz-").lower() + ".test"
    accepted: list[str] = []

    def create_with(vpc_id: str):
        made = r53.create_hosted_zone(
            Name=zone_name,
            CallerReference=ctx.unique_name("sim2real-xsvc-ref-"),
            HostedZoneConfig={"PrivateZone": True, "Comment": "sim2real"},
            VPC={"VPCRegion": region, "VPCId": vpc_id},
        )
        zone_id = made["HostedZone"]["Id"]
        assert re.fullmatch(r"/hostedzone/[A-Z0-9]{1,32}", zone_id), (
            f"CreateHostedZone returned Id {zone_id!r}"
        )
        accepted.append(zone_id)
        ctx.on_cleanup(_guarded(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
        return made

    code, message = _refusal(lambda: create_with(doomed_vpc))
    assert code == "InvalidVPCId", f"a deleted VPC gave {code!r}: {message!r}"
    expected = (
        f"The VPC: {doomed_vpc} in region {region} that you provided is not authorized "
        "to make the association."
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"
    assert accepted == [], f"the refused create still returned zone(s) {accepted!r}"
    assert _zone_ids_named(r53, zone_name) == [], (
        f"a zone named {zone_name!r} exists after the refused create"
    )

    made = create_with(live_vpc)
    zone_id = made["HostedZone"]["Id"]
    assert made["HostedZone"]["Config"]["PrivateZone"] is True, (
        f"the zone made with a live VPC is not private: {made['HostedZone']['Config']!r}"
    )
    vpcs = r53.get_hosted_zone(Id=zone_id)["VPCs"]
    assert [(v["VPCId"], v["VPCRegion"]) for v in vpcs] == [(live_vpc, region)], (
        f"the zone made with the live VPC lists {vpcs!r}"
    )
    assert _zone_ids_named(r53, zone_name) == [zone_id], (
        f"listing zones named {zone_name!r} did not return exactly the accepted zone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
