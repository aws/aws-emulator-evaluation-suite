"""adding-a-spaced-tag-key-to-an-instance-with-metadata-tags-enabled-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "adding-a-spaced-tag-key-to-an-instance-with-metadata-tags-enabled-rejected"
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


def _wait_for(read, done, what: str, budget_s: float = 300.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _instance(ec2, instance_id: str):
    """The instance as DescribeInstances reads it, or None while a fresh id is not yet visible."""
    try:
        return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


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
    _wait_for(
        lambda: (_instance(ec2, instance_id) or {}).get("State", {}).get("Name"),
        lambda s: s == "terminated", "the instance reaching terminated",
    )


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


def _launch(ctx, ec2, label: str, cidr_octet: int, metadata_tags: str, extra_tags: list) -> str:
    """A running t3.micro in a VPC of its own, every teardown registered as it is created."""
    vpc_id = ec2.create_vpc(
        CidrBlock=f"10.{cidr_octet}.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned an id shaped {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=f"10.{cidr_octet}.1.0/24", AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "sim2real", "Value": label}]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), (
        f"CreateSubnet returned an id shaped {subnet_id!r}"
    )
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]+", image_id), f"the AMI parameter resolved to {image_id!r}"
    instance_id = ec2.run_instances(
        ImageId=image_id, InstanceType=_INSTANCE_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        MetadataOptions={"HttpTokens": "required", "InstanceMetadataTags": metadata_tags},
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "sim2real", "Value": label}, *extra_tags]}],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda i=instance_id: _terminate(ec2, i))
    assert re.fullmatch(r"i-[0-9a-f]+", instance_id), (
        f"RunInstances returned an id shaped {instance_id!r}"
    )
    state = _wait_for(
        lambda: (_instance(ec2, instance_id) or {}).get("State", {}).get("Name"),
        lambda s: s in ("running", "terminated"), "the instance reaching running",
    )
    assert state == "running", f"the instance ended {state!r}, expected 'running'"
    return instance_id


def _metadata(ec2, instance_id: str) -> dict:
    """The instance's MetadataOptions once the last change has been applied."""
    return _wait_for(
        lambda: (_instance(ec2, instance_id) or {}).get("MetadataOptions", {}),
        lambda m: m.get("State") == "applied", "the metadata options reaching applied",
    )


def _metadata_tags_become(ec2, instance_id: str, value: str) -> str:
    """Poll until the applied InstanceMetadataTags reads ``value``; reads may trail a change."""
    return _wait_for(
        lambda: _metadata(ec2, instance_id).get("InstanceMetadataTags"),
        lambda v: v == value, f"InstanceMetadataTags reading back {value!r}",
    )


def _tag_keys(ec2, instance_id: str) -> set:
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [instance_id]}]
    )
    return {t["Key"] for page in pages for t in page["Tags"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTags refuses a key with a space on an instance whose metadata tags are enabled, and
    accepts that same key once metadata tags are disabled.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/work-with-tags-in-IMDS.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-mdadd-")
    instance_id = _launch(ctx, ec2, label, 86, "enabled", [])
    assert _metadata(ec2, instance_id)["InstanceMetadataTags"] == "enabled", (
        "the instance must start with metadata tags enabled"
    )

    ec2.create_tags(Resources=[instance_id], Tags=[{"Key": "probe-key", "Value": "x"}])
    _wait_for(lambda: _tag_keys(ec2, instance_id), lambda k: "probe-key" in k,
              "the compliant tag key appearing in DescribeTags")

    def add_spaced():
        return ec2.create_tags(Resources=[instance_id], Tags=[{"Key": _SPACED_KEY, "Value": "x"}])

    refused = _refusal(add_spaced)
    expected = (
        "InvalidParameterValue",
        f"'{_SPACED_KEY}' is not a valid tag key. One or more of the instances on the request is "
        "enabled for Instance Metadata Tags option which can only use letters (a-z, A-Z), numbers "
        "(0-9), and the following characters: '+ - = . , _ : @'. Instance tag keys can't contain "
        "spaces or '/', and can't comprise only '.' (one period), '..' (two periods), or '_index'",
    )
    assert refused == expected, f"adding a spaced key gave {refused!r}, expected {expected!r}"
    keys = _tag_keys(ec2, instance_id)
    assert _SPACED_KEY not in keys, f"a refused CreateTags left the key on: {sorted(keys)!r}"

    ec2.modify_instance_metadata_options(InstanceId=instance_id, InstanceMetadataTags="disabled")
    off = _metadata_tags_become(ec2, instance_id, "disabled")
    assert off == "disabled", f"InstanceMetadataTags read back {off!r} after disabling"

    add_spaced()
    added = _wait_for(lambda: _tag_keys(ec2, instance_id), lambda k: _SPACED_KEY in k,
                      "the spaced tag key appearing once metadata tags are disabled")
    assert {"sim2real", "probe-key", _SPACED_KEY} <= added, f"instance tag keys were {sorted(added)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
