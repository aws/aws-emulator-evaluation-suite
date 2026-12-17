"""launch-with-metadata-tags-enabled-and-a-spaced-tag-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-with-metadata-tags-enabled-and-a-spaced-tag-key-rejected"
GROUP = "instance-metadata"
SERVICES = ["ec2"]

_INSTANCE_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SPACED_KEY = "probe key"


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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it returned {result!r}")


def _terminate(ec2, instance_id: str) -> None:
    """Terminate and wait until terminated, so the subnet and VPC can go next."""
    for attempt in range(6):
        try:
            ec2.terminate_instances(InstanceIds=[instance_id])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound" or attempt == 5:
                raise
            time.sleep(2.0)
    deadline = time.monotonic() + 300.0
    while True:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = reservations[0]["Instances"][0]["State"]["Name"]
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} 300s after TerminateInstances")
        time.sleep(2.0)


def _reaches_running(ec2, instance_id: str) -> str:
    """Poll until the instance settles in running or terminated; a fresh id may not list yet."""
    deadline = time.monotonic() + 300.0
    state = None
    while True:
        try:
            reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            state = reservations[0]["Instances"][0]["State"]["Name"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if state in ("running", "terminated"):
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} 300s after RunInstances")
        time.sleep(2.0)


def _usable_zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_INSTANCE_TYPE!r}; offerings were {sorted(offered)!r}"
    return usable[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With InstanceMetadataTags enabled, RunInstances refuses a tag key containing a space and
    launches nothing, while the same spaced key launches with tags disabled and a compliant key
    launches with tags enabled.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/work-with-tags-in-IMDS.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-behav-mdkey-")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.84.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned an id shaped {vpc_id!r}"

    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.84.1.0/24", AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), (
        f"CreateSubnet returned an id shaped {subnet_id!r}"
    )

    image_id = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]+", image_id), f"the AMI parameter resolved to {image_id!r}"

    def launch(metadata_tags: str, key: str) -> list[str]:
        """Launch one instance for real; every id it returns gets its termination registered."""
        resp = ec2.run_instances(
            ImageId=image_id, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1,
            SubnetId=subnet_id,
            MetadataOptions={"HttpTokens": "required", "InstanceMetadataTags": metadata_tags},
            TagSpecifications=[{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": label}, {"Key": key, "Value": "x"},
            ]}],
        )
        ids = [inst["InstanceId"] for inst in resp.get("Instances", [])]
        for instance_id in ids:
            ctx.on_cleanup(lambda i=instance_id: _terminate(ec2, i))
        return ids

    def tagged(*extra: dict) -> list[str]:
        """Ids of the instances carrying this run's tag, read through the paginated filter."""
        filters = [{"Name": "tag:sim2real", "Values": [label]}, *extra]
        return sorted(
            i["InstanceId"]
            for page in ec2.get_paginator("describe_instances").paginate(Filters=filters)
            for r in page["Reservations"]
            for i in r["Instances"]
        )

    def one_running(ids: list[str], what: str) -> str:
        assert len(ids) == 1, f"{what} returned {len(ids)} instances, expected 1"
        assert re.fullmatch(r"i-[0-9a-f]+", ids[0]), f"{what} returned an id shaped {ids[0]!r}"
        state = _reaches_running(ec2, ids[0])
        assert state == "running", f"{what} ended {state!r}, expected 'running'"
        return ids[0]

    # The spaced key itself is legal while metadata tags are disabled.
    off_id = one_running(launch("disabled", _SPACED_KEY), "the spaced key with tags disabled")

    # Positive control: the compliant neighbour launches with tags enabled and the run's tag
    # filter lists it beside the first instance; its visibility latency bounds the window below.
    started = time.monotonic()
    control_id = one_running(launch("enabled", "probe-key"), "the compliant key with tags enabled")
    both = sorted([off_id, control_id])
    seen: list[str] = []
    for _ in range(15):
        seen = tagged()
        if seen == both:
            break
        time.sleep(2.0)
    assert seen == both, (
        f"the tag filter returned {len(seen)} instance(s), expected the two launched ones"
    )
    latency = time.monotonic() - started

    stray: list[str] = []

    def refused_launch():
        stray.extend(launch("enabled", _SPACED_KEY))
        return stray

    refused = _refusal(refused_launch)
    expected = (
        "InvalidParameterValue",
        f"'{_SPACED_KEY}' is not a valid tag key. Tag keys must match pattern "
        "([0-9a-zA-Z\\\\-_+=,.@:]{1,255}), and must not be a reserved name ('.', '..', '_index')",
    )
    assert refused == expected, (
        f"a spaced tag key with metadata tags enabled gave {refused!r}, expected {expected!r}"
    )
    assert stray == [], f"the refused launch returned {len(stray)} instance id(s), expected none"

    # Absence is held for three times the control's own visibility latency (at least 15 s), so a
    # target that lists a new instance as slowly as the control still shows a stray one.
    hold_until = time.monotonic() + max(3 * latency, 15.0)
    while True:
        listed = tagged()
        assert listed == both, (
            f"after the refusal the tag filter returned {len(listed)} instance(s), "
            "expected only the two launched ones"
        )
        if time.monotonic() >= hold_until:
            break
        time.sleep(2.0)
    spaced = tagged({"Name": "tag-key", "Values": [_SPACED_KEY]})
    assert spaced == [off_id], (
        f"{len(spaced)} instance(s) of this run carry the spaced key, expected only the one "
        "launched with tags disabled"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
