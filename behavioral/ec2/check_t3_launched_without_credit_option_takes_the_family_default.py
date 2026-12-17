"""t3-launched-without-credit-option-takes-the-family-default."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "t3-launched-without-credit-option-takes-the-family-default"
GROUP = "burstable-credits"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_FAMILY = "t3"
_CIDR = "10.86.0.0/16"
_SUBNET = "10.86.8.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _zone_for_type(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    return zones[0]


def _amazon_linux(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is listed in this region"
    image = max(images, key=lambda i: i["CreationDate"])["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"DescribeImages listed ImageId {image!r}"
    return image


def _launch(ctx, ec2, image: str, subnet: str, **extra) -> str:
    iid = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=_labels("instance", ctx.unique_name("sim2real-credit-vm-")), **extra,
    )["Instances"][0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"RunInstances returned InstanceId {iid!r}"

    def _terminate() -> None:
        ec2.terminate_instances(InstanceIds=[iid])
        deadline = time.monotonic() + 300
        state = None
        while time.monotonic() < deadline:
            found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
            state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
            if state == "terminated":
                return
            time.sleep(2)
        raise AssertionError(f"instance still {state!r} 300 s after TerminateInstances")

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 200})
    return iid


def _credit_mode(ec2, iid: str) -> str:
    """The instance's CpuCredits, polled while a just-launched id is not yet readable."""
    for attempt in range(10):
        try:
            specs = ec2.describe_instance_credit_specifications(InstanceIds=[iid])[
                "InstanceCreditSpecifications"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 2))
            continue
        assert [s["InstanceId"] for s in specs] == [iid], (
            f"credit specifications for one instance named {len(specs)} instance(s)"
        )
        return specs[0]["CpuCredits"]
    raise AssertionError("credit specification never became readable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A T3 instance launched with no CreditSpecification takes the CpuCredits the t3 family default
    reports, while one launched with the other option keeps the option it asked for.
    """
    ec2 = ctx.client("ec2")

    default = ec2.get_default_credit_specification(InstanceFamily=_FAMILY)[
        "InstanceFamilyCreditSpecification"]
    assert default["InstanceFamily"] == _FAMILY, (
        f"default credit specification named family {default['InstanceFamily']!r}, not {_FAMILY!r}"
    )
    family_mode = default["CpuCredits"]
    assert family_mode in ("standard", "unlimited"), (
        f"family default CpuCredits was {family_mode!r}, not standard or unlimited"
    )
    other_mode = "standard" if family_mode == "unlimited" else "unlimited"

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=_labels(
        "vpc", ctx.unique_name("sim2real-credit-vpc-")))["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=_SUBNET, AvailabilityZone=_zone_for_type(ec2),
        TagSpecifications=_labels("subnet", ctx.unique_name("sim2real-credit-sub-")),
    )["Subnet"]["SubnetId"]
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"CreateSubnet returned SubnetId {subnet!r}"
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    image = _amazon_linux(ec2)
    inherited = _launch(ctx, ec2, image, subnet)
    chosen = _launch(ctx, ec2, image, subnet, CreditSpecification={"CpuCredits": other_mode})

    got_inherited = _credit_mode(ec2, inherited)
    assert got_inherited == family_mode, (
        f"instance launched without a credit option reads {got_inherited!r}; "
        f"the t3 family default is {family_mode!r}"
    )
    got_chosen = _credit_mode(ec2, chosen)
    assert got_chosen == other_mode, (
        f"instance launched with CpuCredits {other_mode!r} reads {got_chosen!r}"
    )

    after = ec2.get_default_credit_specification(InstanceFamily=_FAMILY)[
        "InstanceFamilyCreditSpecification"]["CpuCredits"]
    assert after == family_mode, (
        f"launching with an explicit {other_mode!r} changed the family default "
        f"from {family_mode!r} to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
