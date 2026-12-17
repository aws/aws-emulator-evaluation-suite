"""describe-instances-reports-tpm-support-only-for-a-nitrotpm-launch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-instances-reports-tpm-support-only-for-a-nitrotpm-launch"
GROUP = "nitrotpm"
SERVICES = ["ec2"]

_TYPE = "t3.small"
_TPM_IMAGE = "TPM-Windows_Server-2022-English-Full-Base-*"
_PLAIN_IMAGE = "Windows_Server-2022-English-Full-Base-*"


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


def _newest_image(ec2, pattern):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": [pattern]},
                 {"Name": "architecture", "Values": ["x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    # The name filter's wildcard also matches longer names; keep the exact family only.
    stem = pattern[:-1]
    family = [i for i in images if i["Name"].startswith(stem)
              and i["Name"][len(stem):len(stem) + 1].isdigit()]
    assert family, f"no available amazon-owned image matches {pattern!r}"
    return max(family, key=lambda i: i["CreationDate"])


def _usable_zone(ec2):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return zones[0]


def _instance(ec2, instance_id):
    pages = ec2.get_paginator("describe_instances").paginate(InstanceIds=[instance_id])
    found = [i for page in pages for r in page["Reservations"] for i in r["Instances"]]
    assert len(found) == 1, f"DescribeInstances by id returned {len(found)} instances"
    return found[0]


def _until_state(ec2, instance_id, state, deadline_s):
    end = time.monotonic() + deadline_s
    while True:
        inst = _instance(ec2, instance_id)
        if inst["State"]["Name"] == state:
            return inst
        if time.monotonic() > end:
            raise AssertionError(
                f"instance stayed {inst['State']['Name']!r}, never {state!r}")
        time.sleep(2)


def _terminate(ec2, instance_id):
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_state(ec2, instance_id, "terminated", 600.0)


def _cap(ctx, wanted_s):
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 660.0))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeInstances reports TpmSupport v2.0 on an instance launched from a NitroTPM image and
    omits the field on one launched from the same family's image without NitroTPM.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/verify-nitrotpm-support-on-instance.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-tpm-")

    tpm_image = _newest_image(ec2, _TPM_IMAGE)
    plain_image = _newest_image(ec2, _PLAIN_IMAGE)
    assert tpm_image.get("TpmSupport") == "v2.0", (
        f"the NitroTPM image reads TpmSupport {tpm_image.get('TpmSupport')!r}"
    )
    assert "TpmSupport" not in plain_image, (
        f"the plain image reads TpmSupport {plain_image['TpmSupport']!r}"
    )
    offered = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]
    assert offered.get("NitroTpmSupport") == "supported", (
        f"{_TYPE} reads NitroTpmSupport {offered.get('NitroTpmSupport')!r}"
    )

    tag = [{"Key": "sim2real", "Value": name}]
    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"VPC id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.74.1.0/24", AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id {subnet_id!r}"

    launched = {}
    for label, image in (("tpm", tpm_image), ("plain", plain_image)):
        instance_id = ec2.run_instances(
            ImageId=image["ImageId"], InstanceType=_TYPE, MinCount=1, MaxCount=1,
            SubnetId=subnet_id,
            TagSpecifications=[{"ResourceType": "instance", "Tags": tag},
                               {"ResourceType": "volume", "Tags": tag}],
        )["Instances"][0]["InstanceId"]
        ctx.on_cleanup(_teardown(lambda i=instance_id: _terminate(ec2, i),
                                 "InvalidInstanceID.NotFound"))
        assert instance_id.startswith("i-"), f"instance id {instance_id!r}"
        launched[label] = instance_id

    tpm = _until_state(ec2, launched["tpm"], "running", _cap(ctx, 600.0))
    plain = _until_state(ec2, launched["plain"], "running", _cap(ctx, 600.0))

    assert tpm["ImageId"] == tpm_image["ImageId"], "the NitroTPM instance reads another image"
    assert tpm.get("TpmSupport") == "v2.0", (
        f"the NitroTPM instance reads TpmSupport {tpm.get('TpmSupport')!r}"
    )
    assert tpm.get("CurrentInstanceBootMode") == "uefi", (
        f"the NitroTPM instance booted {tpm.get('CurrentInstanceBootMode')!r}"
    )
    assert plain["ImageId"] == plain_image["ImageId"], "the plain instance reads another image"
    assert "TpmSupport" not in plain, (
        f"the instance without NitroTPM reads TpmSupport {plain['TpmSupport']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
