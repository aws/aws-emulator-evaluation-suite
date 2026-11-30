"""vvd-subnet-cidr-outside-vpc-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "vvd-subnet-cidr-outside-vpc-rejected"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subnet CIDR outside the VPC's 10.0.0.0/16 is refused with InvalidSubnet.Range -- unless
    the same call also names a bogus AvailabilityZone, in which case the AZ mistake is the one
    reported: AZ validation runs ahead of the CIDR-range check, not beside it.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-rng-")
    vpc = _vpc(ctx, ec2, tag)
    az = _azs(ec2, 1)[0]
    bogus_az = "usw2-az1"  # an AZ ID, not a zone name -- the trajectory's other recorded mistake

    exc = _error(lambda: ec2.create_subnet(VpcId=vpc, CidrBlock="10.1.0.0/24", AvailabilityZone=az))
    assert exc.response["Error"]["Code"] == "InvalidSubnet.Range", (
        f"an out-of-range subnet CIDR raised {exc.response['Error']['Code']!r}"
    )
    assert exc.response["Error"]["Message"] == "The CIDR '10.1.0.0/24' is invalid.", (
        f"the out-of-range refusal read {exc.response['Error']['Message']!r}"
    )
    listed = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"]
    assert listed == [], f"the refused CreateSubnet left subnets behind: {listed!r}"

    # Same out-of-range CIDR, now ALSO with a bogus AZ: the AZ mistake wins, not the CIDR one --
    # an agent fixing the CIDR first would see the same AZ error again, unchanged.
    both_wrong = _error(lambda: ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.1.0.0/24", AvailabilityZone=bogus_az))
    assert both_wrong.response["Error"]["Code"] == "InvalidParameterValue", (
        f"CIDR and AZ both wrong raised {both_wrong.response['Error']['Code']!r}, "
        f"not the AZ refusal that wins when both checks fail"
    )
    assert bogus_az in both_wrong.response["Error"]["Message"], (
        f"the combined refusal must still name the AZ it rejected ({bogus_az}), got "
        f"{both_wrong.response['Error']['Message']!r}"
    )

    # The CIDR corrected but the AZ still bogus: the identical AZ-specific code and message,
    # proving the AZ check ran the same way whether or not the CIDR was ever a problem.
    az_only = _error(lambda: ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.0.1.0/24", AvailabilityZone=bogus_az))
    assert az_only.response["Error"]["Code"] == "InvalidParameterValue", (
        f"a valid CIDR with a bogus AZ raised {az_only.response['Error']['Code']!r}"
    )
    assert az_only.response["Error"]["Message"] == both_wrong.response["Error"]["Message"], (
        f"the AZ refusal must read the same whether or not the CIDR was also wrong: "
        f"{az_only.response['Error']['Message']!r} vs {both_wrong.response['Error']['Message']!r}"
    )
    listed = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Subnets"]
    assert listed == [], f"the three refused CreateSubnet calls left subnets behind: {listed!r}"

    # Positive control: both parameters correct, the trajectory's actual create, succeeds.
    ok = _subnet(ctx, ec2, vpc, "10.0.1.0/24", az, tag)
    assert ok["CidrBlock"] == "10.0.1.0/24", f"the in-range subnet reads {ok['CidrBlock']!r}"


def _error(fn):
    """The ClientError fn() raises. A call that SUCCEEDS is the strongest finding a negative
    can make, so it raises rather than returning a falsy sentinel that reads like a code mismatch."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc
    raise AssertionError("the call succeeded; real AWS rejects it")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; raises if it never clears."""
    from botocore.exceptions import ClientError

    for attempt in range(40):
        try:
            call()
            return
        except ClientError as exc:
            text = str(exc)
            if "NotFound" in text or "does not exist" in text:
                return
            if ("DependencyViolation" in text or "InUse" in text) and attempt < 39:
                time.sleep(5)
                continue
            raise AssertionError(f"could not delete {what}: {exc}") from exc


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
