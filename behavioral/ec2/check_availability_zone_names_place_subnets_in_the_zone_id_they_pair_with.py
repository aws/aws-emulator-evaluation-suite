"""availability-zone-names-place-subnets-in-the-zone-id-they-pair-with."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "availability-zone-names-place-subnets-in-the-zone-id-they-pair-with"
GROUP = "availability-zones"
SERVICES = ["ec2"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(kind: str, label: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _subnet(ctx, ec2, vpc_id: str, cidr: str, label: str, **where) -> dict:
    made = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=cidr, TagSpecifications=_labels("subnet", label), **where
    )["Subnet"]
    sid = made["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"subnet id {sid!r}"
    return made


def _read_subnet(ec2, subnet_id: str) -> dict:
    deadline = time.monotonic() + 60
    while True:
        try:
            return ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSubnetID.NotFound":
                raise
            if time.monotonic() > deadline:
                raise
        time.sleep(2)


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every ZoneName DescribeAvailabilityZones returns belongs to this Region and places a
    subnet in the ZoneId listed beside it; a subnet placed by ZoneId reports that ZoneName.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeAvailabilityZones.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-azmap-")

    zones = ec2.describe_availability_zones(
        Filters=[
            {"Name": "zone-type", "Values": ["availability-zone"]},
            {"Name": "state", "Values": ["available"]},
        ]
    )["AvailabilityZones"]
    assert len(zones) >= 2, f"expected at least two available zones, got {zones!r}"
    foreign = [z["ZoneName"] for z in zones if z["RegionName"] != ctx.region]
    assert foreign == [], f"zones outside {ctx.region!r} were listed: {foreign!r}"
    by_name = {z["ZoneName"]: z["ZoneId"] for z in zones}
    malformed = {n: i for n, i in by_name.items() if not re.fullmatch(r"[a-z]{2,4}\d-az\d", i)}
    assert malformed == {}, f"zone ids not in the <region code>-az<n> form: {malformed!r}"
    assert len(by_name) == len(zones), f"zone names repeat: {[z['ZoneName'] for z in zones]!r}"
    assert len(set(by_name.values())) == len(zones), f"zone ids repeat: {by_name!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.77.0.0/24", TagSpecifications=_labels("vpc", label)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r}"

    names = sorted(by_name)
    assert len(names) <= 15, f"more zones than /28 subnets fit beside one more in a /24: {names!r}"
    placed = {}
    for i, name in enumerate(names):
        made = _subnet(ctx, ec2, vpc_id, f"10.77.0.{i * 16}/28", label, AvailabilityZone=name)
        placed[name] = _read_subnet(ec2, made["SubnetId"])
    for name, sub in placed.items():
        assert sub["AvailabilityZone"] == name, f"subnet asked for {name!r} landed in {sub!r}"
        assert sub["AvailabilityZoneId"] == by_name[name], (
            f"zone {name!r} is listed with id {by_name[name]!r}, but its subnet reports "
            f"{sub['AvailabilityZoneId']!r}"
        )

    first = names[0]
    by_id = _subnet(ctx, ec2, vpc_id, f"10.77.0.{len(names) * 16}/28", label,
                    AvailabilityZoneId=by_name[first])
    by_id_read = _read_subnet(ec2, by_id["SubnetId"])
    assert by_id_read["AvailabilityZone"] == first, (
        f"a subnet placed by zone id {by_name[first]!r} reports zone {by_id_read['AvailabilityZone']!r},"
        f" not {first!r}"
    )
    assert by_id_read["AvailabilityZoneId"] == by_name[first], (
        f"a subnet placed by zone id {by_name[first]!r} reports zone id "
        f"{by_id_read['AvailabilityZoneId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
