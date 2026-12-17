"""launch-with-metadata-tags-enabled-and-a-slash-tag-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-with-metadata-tags-enabled-and-a-slash-tag-key-rejected"
GROUP = "instance-metadata"
SERVICES = ["ec2"]

_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"
_LEGAL_KEY = "team:launch.probe"
_SLASH_KEY = "team/launch.probe"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the launch to be refused, but it succeeded: {result!r}")


def _terminate_and_wait(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )


def _usable_zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_INSTANCE_TYPE!r}; offerings were {sorted(offered)!r}"
    return zones[0]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With InstanceMetadataTags enabled, RunInstances refuses an instance tag key holding '/'
    and launches nothing, while the same key launches with tags disabled and a legal key
    launches with tags enabled.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/work-with-tags-in-IMDS.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-mdkey")
    marks = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.43.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"unexpected vpc id shape {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.43.3.0/24", AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"unexpected subnet id shape {subnet_id!r}"

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]+", ami), f"{_AMI_PARAMETER} resolved to {ami!r}"

    def launch(key: str, metadata_tags: str) -> list[str]:
        """A real launch; each instance it starts has its termination registered at once."""
        resp = ec2.run_instances(
            ImageId=ami, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
            MetadataOptions={"HttpTokens": "required", "InstanceMetadataTags": metadata_tags},
            TagSpecifications=[{"ResourceType": "instance",
                                "Tags": marks + [{"Key": key, "Value": "probe"}]}],
        )
        ids = [inst["InstanceId"] for inst in resp["Instances"]]
        for instance_id in ids:
            ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate_and_wait(ec2, i),
                                     "InvalidInstanceID.NotFound"))
        return ids

    def running(ids: list[str], what: str) -> str:
        assert len(ids) == 1, f"{what} started {len(ids)} instances, expected 1"
        assert re.fullmatch(r"i-[0-9a-f]+", ids[0]), f"{what} returned id shape {ids[0]!r}"
        ec2.get_waiter("instance_running").wait(
            InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )
        state = ec2.describe_instances(InstanceIds=ids)["Reservations"][0]["Instances"][0]
        assert state["State"]["Name"] == "running", f"{what} is {state['State']['Name']!r}"
        return ids[0]

    def in_subnet(*extra: dict) -> list[str]:
        """Instances in this run's subnet, read through the paginated filter."""
        return sorted(
            i["InstanceId"]
            for page in ec2.get_paginator("describe_instances").paginate(
                Filters=[{"Name": "subnet-id", "Values": [subnet_id]}, *extra]
            )
            for r in page["Reservations"] for i in r["Instances"]
        )

    # The '/' key is a legal instance tag key while metadata tags are disabled.
    slash_off = running(launch(_SLASH_KEY, "disabled"), "the '/' key with metadata tags disabled")

    # Positive control on the same wiring: a legal key launches with metadata tags enabled and
    # the subnet filter lists both; its visibility latency bounds the absence window below.
    started = time.monotonic()
    legal_on = running(launch(_LEGAL_KEY, "enabled"), "the legal key with metadata tags enabled")
    both = sorted([slash_off, legal_on])
    seen: list[str] = []
    for _ in range(15):
        seen = in_subnet()
        if seen == both:
            break
        time.sleep(2.0)
    assert seen == both, f"the subnet filter listed {len(seen)} instance(s), expected the 2 launched"
    latency = time.monotonic() - started

    stray: list[str] = []

    def launch_slash_key_enabled():
        stray.extend(launch(_SLASH_KEY, "enabled"))
        return stray

    refused = _refusal(launch_slash_key_enabled)
    expected = ("InvalidParameterValue",
                f"'{_SLASH_KEY}' is not a valid tag key. Tag keys must match pattern "
                r"([0-9a-zA-Z\\-_+=,.@:]{1,255}), and must not be a reserved name "
                "('.', '..', '_index')")
    assert refused == expected, f"a '/' tag key with metadata tags enabled gave {refused!r}"
    assert stray == [], f"the refused launch returned {len(stray)} instance id(s), expected none"

    # Absence is held for three times the control's visibility latency (at least 15 s), so a
    # target listing a new instance as slowly as the control would still show a stray one.
    hold_until = time.monotonic() + max(3 * latency, 15.0)
    while True:
        listed = in_subnet()
        assert listed == both, (
            f"after the refusal the subnet filter listed {len(listed)} instance(s), expected 2"
        )
        if time.monotonic() >= hold_until:
            break
        time.sleep(2.0)
    carriers = in_subnet({"Name": "tag-key", "Values": [_SLASH_KEY]})
    assert carriers == [slash_off], (
        f"{len(carriers)} instance(s) carry the '/' key, expected only the one with tags disabled"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
