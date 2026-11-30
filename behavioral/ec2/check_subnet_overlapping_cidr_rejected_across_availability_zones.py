"""subnet-overlapping-cidr-rejected-across-availability-zones."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "subnet-overlapping-cidr-rejected-across-availability-zones"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subnet CIDR overlapping an existing subnet is refused with InvalidSubnet.Conflict and its
    exact message, even when the new subnet targets a different availability zone than the one
    holding the conflicting CIDR; a non-overlapping CIDR in that same zone still succeeds.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-ovl-")
    vpc = _vpc(ctx, ec2, tag)
    zones = _azs(ec2, 2)
    first = _subnet(ctx, ec2, vpc, "10.0.1.0/24", zones[0], tag)

    conflict_cidr = "10.0.1.128/25"
    code, message = _error_code(lambda: ec2.create_subnet(
        VpcId=vpc, CidrBlock=conflict_cidr, AvailabilityZone=zones[1]))
    assert code == "InvalidSubnet.Conflict", f"an overlapping subnet CIDR raised {code!r}"
    expected_message = f"The CIDR '{conflict_cidr}' conflicts with another subnet"
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"
    listed = [s["SubnetId"] for s in ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"]]
    assert listed == [first["SubnetId"]], f"after the refusal the VPC lists {listed!r}"

    # Twin control: the same target zone that just refused the overlap accepts a CIDR that does
    # not overlap, isolating the rejection to the CIDR rather than the zone.
    second = _subnet(ctx, ec2, vpc, "10.0.2.0/24", zones[1], tag)
    readback = ec2.describe_subnets(SubnetIds=[second["SubnetId"]])["Subnets"][0]
    assert readback["AvailabilityZone"] == zones[1], f"the adjacent subnet landed in {readback['AvailabilityZone']!r}"
    assert readback["CidrBlock"] == "10.0.2.0/24", f"the adjacent subnet has CIDR {readback['CidrBlock']!r}"
    both = sorted(s["SubnetId"] for s in ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"])
    assert both == sorted([first["SubnetId"], second["SubnetId"]]), f"the VPC now lists {both!r}"


# ===== helpers =====
def _error_code(fn) -> tuple[str, str]:
    """The (code, message) of the AWS error fn() raises; an unexpected success raises instead of
    returning a falsy sentinel that reads like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; a failed delete raises."""
    from botocore.exceptions import ClientError

    for _ in range(40):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code:
                return
            if "DependencyViolation" not in code:
                raise RuntimeError(f"could not delete {what}: {code}") from exc
            time.sleep(5)
    raise RuntimeError(f"{what} still not deletable after retries")


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
