"""list-zones-by-a-deleted-vpc-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-zones-by-a-deleted-vpc-rejected"
GROUP = "private-zones"
SERVICES = ["ec2", "route53"]

_REFUSAL_BUDGET_S = 180.0  # Route 53 learns of an EC2 VPC deletion a little after EC2 reports it


def _guarded(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and treats only the resource's not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _new_vpc(ctx, ec2, cidr: str) -> str:
    made = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-vpc-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )
    vpc_id = made["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(_guarded(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    return vpc_id


def _zones_of(r53, vpc_id: str, region: str) -> list[str]:
    """Every hosted zone id Route 53 lists for the VPC, all pages."""
    ids: list[str] = []
    kwargs = {"VPCId": vpc_id, "VPCRegion": region}
    while True:
        page = r53.list_hosted_zones_by_vpc(**kwargs)
        ids.extend(s["HostedZoneId"] for s in page["HostedZoneSummaries"])
        if not page.get("NextToken"):
            return ids
        kwargs["NextToken"] = page["NextToken"]


def _await_ec2_not_found(ec2, vpc_id: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ec2.describe_vpcs(VpcIds=[vpc_id])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidVpcID.NotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"EC2 still describes VPC it deleted after {budget_s}s")
        time.sleep(2)


def _first_refusal(r53, vpc_id: str, region: str, budget_s: float) -> tuple[str, str]:
    """Poll ListHostedZonesByVPC until it refuses; (code, message) of that refusal."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            r53.list_hosted_zones_by_vpc(VPCId=vpc_id, VPCRegion=region)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListHostedZonesByVPC still answered for the deleted VPC after {budget_s}s"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListHostedZonesByVPC answers for a live VPC but, once EC2 deletes that VPC, refuses it with
    AccessDenied naming it not owned, while a sibling VPC still lists its private zone.
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    region = ctx.region

    kept_vpc = _new_vpc(ctx, ec2, "10.83.0.0/16")
    doomed_vpc = _new_vpc(ctx, ec2, "10.84.0.0/16")
    assert doomed_vpc != kept_vpc, "two CreateVpc calls returned the same VpcId"

    zone_name = ctx.unique_name("sim2real-xsvc-pz-").lower() + ".test"
    made = r53.create_hosted_zone(
        Name=zone_name,
        CallerReference=ctx.unique_name("sim2real-xsvc-ref-"),
        HostedZoneConfig={"PrivateZone": True, "Comment": "sim2real"},
        VPC={"VPCRegion": region, "VPCId": kept_vpc},
    )
    zone_path = made["HostedZone"]["Id"]
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]{1,32}", zone_path), (
        f"CreateHostedZone returned Id {zone_path!r}"
    )
    zone_id = zone_path.split("/")[-1]
    ctx.on_cleanup(_guarded(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))

    kept_before = _zones_of(r53, kept_vpc, region)
    assert zone_id in kept_before, (
        f"the VPC the zone was created with does not list it: {kept_before!r}"
    )
    doomed_before = _zones_of(r53, doomed_vpc, region)
    assert zone_id not in doomed_before, (
        f"a VPC never associated with the zone lists it: {doomed_before!r}"
    )

    ec2.delete_vpc(VpcId=doomed_vpc)
    _await_ec2_not_found(ec2, doomed_vpc, 60.0)

    code, message = _first_refusal(r53, doomed_vpc, region, _REFUSAL_BUDGET_S)
    assert code == "AccessDenied", f"the deleted VPC was refused with {code!r}: {message!r}"
    expected = f"The VPC: {doomed_vpc} in region {region} that you provided is not owned by you."
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    kept_after = _zones_of(r53, kept_vpc, region)
    assert zone_id in kept_after, (
        f"the live VPC stopped listing its zone after a sibling VPC was deleted: {kept_after!r}"
    )
    vpcs = r53.get_hosted_zone(Id=zone_id)["VPCs"]
    assert [v["VPCId"] for v in vpcs] == [kept_vpc], f"the zone's VPCs became {vpcs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
