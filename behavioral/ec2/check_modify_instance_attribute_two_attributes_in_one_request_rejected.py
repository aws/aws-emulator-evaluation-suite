"""modify-instance-attribute-two-attributes-in-one-request-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'modify-instance-attribute-two-attributes-in-one-request-rejected'
GROUP = 'instance-attributes'
SERVICES = ['ec2']

_TYPE = "t3.micro"
_CIDR = "10.72.0.0/24"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the instance and poll until it reads terminated, so its subnet can go."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        if found[0]["Instances"][0]["State"]["Name"] == "terminated":
            return
        time.sleep(2)
    raise AssertionError("the instance did not reach terminated within 300 s")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyInstanceAttribute takes one attribute per request: naming two is refused with
    InvalidParameterCombination and changes neither, while one request per attribute sets each.
    """
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "Amazon lists no available Amazon Linux 2023 x86_64 image"
    ami = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    name = ctx.unique_name("sim2real-insattr2-")

    def tagged(resource_type: str) -> list:
        return [{"ResourceType": resource_type, "Tags": [
            {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]

    vpc = ec2.create_vpc(CidrBlock=_CIDR, TagSpecifications=tagged("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_CIDR, AvailabilityZone=zones[0],
                               TagSpecifications=tagged("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=tagged("instance") + tagged("volume"),
    )
    iid = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, iid), "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    def read(attr: str, key: str):
        return ec2.describe_instance_attribute(InstanceId=iid, Attribute=attr)[key]["Value"]

    assert (read("sourceDestCheck", "SourceDestCheck"),
            read("instanceInitiatedShutdownBehavior", "InstanceInitiatedShutdownBehavior")) == (
        True, "stop"), "a new instance should start with sourceDestCheck true and shutdown 'stop'"

    got = _error(lambda: ec2.modify_instance_attribute(
        InstanceId=iid, SourceDestCheck={"Value": False},
        InstanceInitiatedShutdownBehavior={"Value": "terminate"}))
    want = ("InvalidParameterCombination", "The request must contain a single attribute")
    assert got == want, f"setting two attributes in one request answered {got!r}, expected {want!r}"

    unchanged = (read("sourceDestCheck", "SourceDestCheck"),
                 read("instanceInitiatedShutdownBehavior", "InstanceInitiatedShutdownBehavior"))
    assert unchanged == (True, "stop"), (
        f"after the refusal the two attributes read {unchanged!r}, expected (True, 'stop')"
    )

    ec2.modify_instance_attribute(InstanceId=iid, SourceDestCheck={"Value": False})
    ec2.modify_instance_attribute(
        InstanceId=iid, InstanceInitiatedShutdownBehavior={"Value": "terminate"})
    deadline = time.monotonic() + 60
    now = unchanged
    while time.monotonic() < deadline:
        now = (read("sourceDestCheck", "SourceDestCheck"),
               read("instanceInitiatedShutdownBehavior", "InstanceInitiatedShutdownBehavior"))
        if now == (False, "terminate"):
            break
        time.sleep(2)
    assert now == (False, "terminate"), (
        f"after one request per attribute they read {now!r}, expected (False, 'terminate')"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
