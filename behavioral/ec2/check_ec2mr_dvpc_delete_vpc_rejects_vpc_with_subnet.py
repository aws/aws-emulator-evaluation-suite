"""ec2mr-dvpc-delete-vpc-rejects-vpc-with-subnet."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2mr-dvpc-delete-vpc-rejects-vpc-with-subnet"
GROUP = "default-vpc-membership-rejection"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A rejected DeleteVpc leaves the VPC's isDefault=false classification untouched, not just its
    existence: the field and the isDefault=false filter it joins must both survive unperturbed."""
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    vpc = ec2.create_vpc(CidrBlock="10.187.0.0/16",
                         TagSpecifications=_tags("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")

    az = _usable_az(ec2)
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.187.1.0/24", AvailabilityZone=az,
                              TagSpecifications=_tags("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _drop_subnet(ctx, subnet))

    # --- break exactly one thing: delete the VPC while the subnet exists ---------------------- #
    code, message = _error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert (code, message) == (
        "DependencyViolation", f"The vpc '{vpc}' has dependencies and cannot be deleted.",
    ), f"DeleteVpc on {vpc!r} while subnet {subnet!r} exists returned {(code, message)!r}"

    # --- the effect is ABSENT: the VPC survives, AND its isDefault=false classification does too - #
    still = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"]
    assert [v["VpcId"] for v in still] == [vpc], (
        f"VPC {vpc!r} no longer describes after a REJECTED delete: {still!r}"
    )
    assert still[0]["State"] == "available", (
        f"VPC {vpc!r} is {still[0]['State']!r} after a rejected delete, expected 'available'"
    )
    subs = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"]
    assert [s["SubnetId"] for s in subs] == [subnet], (
        f"subnet {subnet!r} no longer describes after the rejected VPC delete: {subs!r}"
    )
    # The attempted-and-rejected mutation must not perturb the field a derivation reads directly...
    assert "IsDefault" in still[0] and still[0]["IsDefault"] is False, (
        f"VPC {vpc!r} reports IsDefault={still[0].get('IsDefault')!r} after a rejected delete, "
        f"expected exactly False"
    )
    # ...nor the isDefault=false filter it joins, which a derivation may use instead of the field.
    false_side = {v["VpcId"] for v in ec2.describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": ["false"]}])["Vpcs"]}
    assert vpc in false_side, (
        f"VPC {vpc!r} dropped out of the isDefault=false set {sorted(false_side)!r} after a rejected "
        f"delete"
    )

    # --- the positive control: subnet first, then the identical delete succeeds ---------------- #
    ec2.delete_subnet(SubnetId=subnet)
    _poll_until(lambda: _subnet_code(ec2, subnet), lambda c: c == "InvalidSubnetID.NotFound",
                timeout_s=120.0, interval_s=2.0, description=f"subnet {subnet} gone")
    ec2.delete_vpc(VpcId=vpc)
    gone_code, gone_message = _poll_until(
        lambda: _vpc_error(ec2, vpc), lambda cm: cm[0] == "InvalidVpcID.NotFound",
        timeout_s=120.0, interval_s=2.0, description=f"vpc {vpc} gone")
    assert (gone_code, gone_message) == (
        "InvalidVpcID.NotFound", f"The vpc ID '{vpc}' does not exist",
    ), (
        f"after deleting the subnet and then the VPC, describing {vpc!r} returned "
        f"{(gone_code, gone_message)!r}"
    )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error(fn) -> tuple[str, str]:
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _vpc_error(ec2, vpc: str) -> tuple[str, str]:
    """The (code, message) describing a VPC that should be gone raises; ("<succeeded>", "") while
    it still resolves."""
    from botocore.exceptions import ClientError

    try:
        ec2.describe_vpcs(VpcIds=[vpc])
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    return "<succeeded>", ""


def _subnet_code(ec2, subnet: str) -> str:
    from botocore.exceptions import ClientError

    try:
        ec2.describe_subnets(SubnetIds=[subnet])
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _usable_az(ec2, instance_type: str = "t3.micro") -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, (
        f"no available AZ in {ec2.meta.region_name!r} offers {instance_type!r}; offerings were "
        f"{sorted(offered)!r}"
    )
    return usable[0]


def _drop_subnet(ctx, subnet: str) -> None:
    try:
        ctx.client("ec2").delete_subnet(SubnetId=subnet)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NotFound" not in str(exc):
            raise RuntimeError(f"subnet {subnet} not deleted: {exc}") from exc


def _drop_vpc(ctx, vpc: str) -> None:
    try:
        ctx.client("ec2").delete_vpc(VpcId=vpc)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NotFound" not in str(exc):
            raise RuntimeError(f"vpc {vpc} not deleted: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
