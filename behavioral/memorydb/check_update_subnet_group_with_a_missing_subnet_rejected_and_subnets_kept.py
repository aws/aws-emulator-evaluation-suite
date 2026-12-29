"""update-subnet-group-with-a-missing-subnet-rejected-and-subnets-kept."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-subnet-group-with-a-missing-subnet-rejected-and-subnets-kept"
GROUP = "subnet-groups"
SERVICES = ["memorydb"]

# Well-formed but never allocated in this account: the check creates no subnet with this id.
_ABSENT_SUBNET = "subnet-0fedcba9876543210"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call fails the check with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused and returned {answer!r}")


def _undo(fn, *gone: str):
    """A cleanup running ``fn`` that treats only ``gone`` codes as already deleted."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _delete_vpc(ec2, vpc_id: str) -> None:
    """Delete the VPC, waiting out a dependency still being released with bounded backoff."""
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
        time.sleep(min(2 ** attempt, 20))


def _subnet_ids(group: dict) -> set:
    return {s["Identifier"] for s in group["Subnets"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateSubnetGroup refuses a subnet list naming a subnet that does not exist, and the group keeps
    the subnet it had; adding a second real subnet of the same VPC is then accepted.
    """
    ec2 = ctx.client("ec2")
    mdb = ctx.client("memorydb")
    label = [{"Key": "sim2real", "Value": CHECK}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region lists {len(zones)} available zones, two are needed"

    vpc = ec2.create_vpc(
        CidrBlock="10.61.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label + [{"Key": "Name", "Value": ctx.unique_name("sim2real-sng-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ec2, vpc))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned a VPC id of shape {len(vpc)} chars"
    made = []
    for index, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.61.{index}.0/24",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_undo(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"CreateSubnet returned a subnet id of {len(sid)} chars"
        made.append(sid)
    first, second = made
    assert first != second, "the two created subnets share one id"

    group = ctx.unique_name("sim2real-sng-").lower()
    created = mdb.create_subnet_group(SubnetGroupName=group, SubnetIds=[first], Tags=label)["SubnetGroup"]
    ctx.on_cleanup(_undo(lambda: mdb.delete_subnet_group(SubnetGroupName=group), "SubnetGroupNotFoundFault"))
    assert _subnet_ids(created) == {first}, f"the new group holds {_subnet_ids(created)!r}"

    code, message = _refusal(
        lambda: mdb.update_subnet_group(SubnetGroupName=group, SubnetIds=[first, _ABSENT_SUBNET])
    )
    assert code == "InvalidParameterValueException", f"a missing subnet in the update was refused with {code!r}"
    assert message == f"The provided input subnet ids are invalid : [{_ABSENT_SUBNET}].", f"the refusal message was {message!r}"

    kept = mdb.describe_subnet_groups(SubnetGroupName=group)["SubnetGroups"][0]
    assert _subnet_ids(kept) == {first}, f"after the refusal the group holds {_subnet_ids(kept)!r}"
    assert kept["VpcId"] == vpc, "after the refusal the group reports a VPC other than its own"

    mdb.update_subnet_group(SubnetGroupName=group, SubnetIds=[first, second])
    for _ in range(15):
        widened = _subnet_ids(mdb.describe_subnet_groups(SubnetGroupName=group)["SubnetGroups"][0])
        if widened == {first, second}:
            break
        time.sleep(2)
    assert widened == {first, second}, f"the accepted update left {widened!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
