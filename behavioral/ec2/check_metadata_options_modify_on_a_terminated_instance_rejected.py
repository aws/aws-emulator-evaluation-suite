"""metadata-options-modify-on-a-terminated-instance-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-options-modify-on-a-terminated-instance-rejected"
GROUP = "instance-metadata-options"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_VPC_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.4.0/24"
_LAUNCH_OPTIONS = {"HttpTokens": "optional", "HttpEndpoint": "enabled", "HttpPutResponseHopLimit": 1}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _labels(name: str) -> list:
    return [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]


def _state_of(ec2, instance_id: str):
    """The instance's state name, or None while the new id is not yet visible."""
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    found = [i for r in reservations for i in r["Instances"] if i["InstanceId"] == instance_id]
    return found[0]["State"]["Name"] if found else None


def _until_state(ec2, instance_id: str, want: str, budget_s: float = 600.0) -> None:
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = _state_of(ec2, instance_id)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance never reached {want!r} in {budget_s}s; last {seen!r}")
        time.sleep(2)


def _terminate_and_wait(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_state(ec2, instance_id, "terminated")


def _delete_subnet(ec2, subnet_id: str, budget_s: float = 300.0) -> None:
    """Wait until no network interface is left in the subnet, then delete it once."""
    deadline = time.monotonic() + budget_s
    while True:
        left = ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"]
        if not left:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(left)} network interface(s) still in the subnet after {budget_s}s")
        time.sleep(2)


def _options(ec2, instance_id: str) -> dict:
    reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return [i for r in reservations for i in r["Instances"]][0]["MetadataOptions"]


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises too, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until_hop_limit(ec2, instance_id: str, want: int, budget_s: float = 120.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = _options(ec2, instance_id)
        if got["HttpPutResponseHopLimit"] == want and got["State"] == "applied":
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"the hop limit never read {want} applied in {budget_s}s: {got!r}")
        time.sleep(2)


def _launch(ctx, ec2, name: str) -> str:
    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": _labels(name)}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned {vpc_id!r}, not a VPC id"

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _labels(name)}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ec2, subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet returned {subnet_id!r}, not a subnet id"

    image = ctx.client("ssm").get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} resolved to {image!r}, not an image id"
    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        MetadataOptions=_LAUNCH_OPTIONS,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": _labels(name)},
            {"ResourceType": "volume", "Tags": _labels(name)},
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate_and_wait(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"RunInstances returned {instance_id!r}, not an instance id"
    _until_state(ec2, instance_id, "running")
    return instance_id


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyInstanceMetadataOptions is refused with IncorrectInstanceState once the instance is
    terminated, and the options it last applied stay as they were; the same call worked while it ran.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceMetadataOptions.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-imtr-")
    instance_id = _launch(ctx, ec2, name)

    control = ec2.modify_instance_metadata_options(InstanceId=instance_id, HttpPutResponseHopLimit=2)
    assert control["InstanceMetadataOptions"]["HttpPutResponseHopLimit"] == 2, (
        f"the running instance's modify answered {control['InstanceMetadataOptions']!r}"
    )
    before = _until_hop_limit(ec2, instance_id, 2)

    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_state(ec2, instance_id, "terminated")

    refused = _refusal(lambda: ec2.modify_instance_metadata_options(
        InstanceId=instance_id, HttpPutResponseHopLimit=3))
    assert refused == (
        "IncorrectInstanceState",
        f"Instance '{instance_id}' is 'terminated'. You can only update instance metadata "
        "options on running or stopped instances.",
    ), f"modifying a terminated instance's metadata options answered {refused!r}"

    after = _options(ec2, instance_id)
    assert after["HttpPutResponseHopLimit"] == before["HttpPutResponseHopLimit"] == 2, (
        f"the refused change still moved the hop limit: before {before!r}, after {after!r}"
    )
    assert after["HttpTokens"] == "optional", f"the refused change moved HttpTokens: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
