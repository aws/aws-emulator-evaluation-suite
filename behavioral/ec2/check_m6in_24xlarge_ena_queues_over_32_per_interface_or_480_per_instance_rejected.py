"""m6in-24xlarge-ena-queues-over-32-per-interface-or-480-per-instance-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6in-24xlarge-ena-queues-over-32-per-interface-or-480-per-instance-rejected"
GROUP = "ena-queue-limits"
SERVICES = ["ec2"]

_TYPE = "m6in.24xlarge"  # large-instance: only ever sent with DryRun, so no instance starts
_PER_INTERFACE = 32
_INSTANCE_POOL = 480
_WOULD_SUCCEED = "Request would have succeeded, but DryRun flag is set."


def _dry_run(ec2, call):
    """The error code and message a DryRun launch answers; an actual launch is terminated and fails."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    started = [i["InstanceId"] for i in out.get("Instances", [])]
    if started:
        ec2.terminate_instances(InstanceIds=started)
    raise AssertionError(f"DryRun was not honoured: {len(started)} instance(s) were launched")


def _zone_offering(ec2, itype):
    offering = {
        row["Location"]
        for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    available = sorted(
        zone["ZoneName"]
        for zone in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if zone["ZoneName"] in offering
    )
    assert available, f"{itype} is offered in no available zone (offerings: {sorted(offering)!r})"
    return available[0]


def _amazon_linux_image(ec2):
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "Amazon publishes no available Amazon Linux 2023 x86_64 image here"
    newest = sorted(found, key=lambda img: img["CreationDate"])[-1]["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", newest), f"DescribeImages answered an ImageId of {newest!r}"
    return newest


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An m6in.24xlarge launch takes at most 32 ENA queues per interface and 480 in all: 32 and 15
    interfaces of 32 are accepted, 33 on one interface and one queue past 480 are refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-enam6in-")
    tagging = [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]

    vpc = ec2.create_vpc(
        CidrBlock="10.65.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tagging}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc answered a VpcId of {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.65.16.0/24",
        AvailabilityZone=_zone_offering(ec2, _TYPE),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagging}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet answered a SubnetId of {subnet!r}"
    ami = _amazon_linux_image(ec2)

    def dry_launch(counts):
        specs = [
            {"DeviceIndex": position, "SubnetId": subnet, "EnaQueueCount": queues}
            for position, queues in enumerate(counts)
        ]
        return _dry_run(
            ec2,
            lambda: ec2.run_instances(  # large-instance: DryRun only, nothing starts
                ImageId=ami,
                InstanceType=_TYPE,
                MinCount=1,
                MaxCount=1,
                NetworkInterfaces=specs,
                TagSpecifications=[{"ResourceType": "instance", "Tags": tagging}],
                DryRun=True,
            ),
        )

    single = dry_launch([_PER_INTERFACE])
    assert single == ("DryRunOperation", _WOULD_SUCCEED), (
        f"one interface with {_PER_INTERFACE} queues answered {single!r}"
    )
    too_many = dry_launch([_PER_INTERFACE + 1])
    expected = (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed value "
        f"of {_PER_INTERFACE}",
    )
    assert too_many == expected, f"one interface with {_PER_INTERFACE + 1} queues answered {too_many!r}"

    # Fifteen interfaces at the per-interface maximum fill the instance's pool exactly.
    filled = [_PER_INTERFACE] * (_INSTANCE_POOL // _PER_INTERFACE)
    whole = dry_launch(filled)
    assert whole == ("DryRunOperation", _WOULD_SUCCEED), (
        f"{len(filled)} interfaces totalling {_INSTANCE_POOL} queues answered {whole!r}"
    )
    overfilled = dry_launch(filled + [1])
    expected_sum = (
        "InvalidParameterValue",
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {_INSTANCE_POOL}",
    )
    assert overfilled == expected_sum, (
        f"{len(filled) + 1} interfaces totalling {_INSTANCE_POOL + 1} queues answered {overfilled!r}"
    )

    present = [
        inst["InstanceId"]
        for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "subnet-id", "Values": [subnet]}]
        )
        for res in page["Reservations"]
        for inst in res["Instances"]
    ]
    assert present == [], f"the dry runs left {len(present)} instance(s) in the subnet"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
