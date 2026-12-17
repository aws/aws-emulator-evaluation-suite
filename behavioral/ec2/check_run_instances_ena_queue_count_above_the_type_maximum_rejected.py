"""run-instances-ena-queue-count-above-the-type-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-ena-queue-count-above-the-type-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8in.xlarge"
# The guide's ENA queue table: m8in.xlarge allows at most 4 queues per interface.
_MAX_QUEUES = 4
# A legal count below the type's default of 4, so a launch that ignored the request would show.
_BELOW_DEFAULT = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    # A pending instance moves straight to shutting-down; poll for terminated, bounded.
    deadline = time.monotonic() + 420
    pause = 2.0
    while True:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        states = [i["State"]["Name"] for r in res for i in r["Instances"]]
        if states == ["terminated"]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {states!r} after terminating it")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet once no interface of a terminated instance still sits in it."""
    deadline = time.monotonic() + 180
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError("network interfaces still hold the subnet after 180 s")
        time.sleep(2)
    ec2.delete_subnet(SubnetId=subnet_id)


def _tag_specs(kinds, name: str, attempt: str):
    tags_ = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "Name", "Value": name},
        {"Key": "sim2real-attempt", "Value": attempt},
    ]
    return [{"ResourceType": k, "Tags": tags_} for k in kinds]


def _usable_zone(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _launch(ec2, image: str, subnet: str, queues: list, name: str, attempt: str):
    return ec2.run_instances(
        ImageId=image,
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        NetworkInterfaces=[
            {
                "DeviceIndex": index,
                "SubnetId": subnet,
                "EnaQueueCount": count,
                "DeleteOnTermination": True,
            }
            for index, count in enumerate(queues)
        ],
        TagSpecifications=_tag_specs(["instance", "volume", "network-interface"], name, attempt),
    )


def _instances_tagged(ec2, attempt: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real-attempt", "Values": [attempt]}]
    )
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _queue_counts(ec2, instance_id: str, devices: int, deadline_s: float) -> dict:
    """The EnaQueueCount of each attached interface, by device index, once all are listed."""
    deadline = time.monotonic() + deadline_s
    while True:
        try:
            res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            res = []
        enis = [e for r in res for i in r["Instances"] for e in i.get("NetworkInterfaces", [])]
        counts = {
            e["Attachment"]["DeviceIndex"]: e["Attachment"].get("EnaQueueCount")
            for e in enis
            if "Attachment" in e
        }
        if len(counts) == devices:
            return counts
        if time.monotonic() > deadline:
            raise AssertionError(f"instance shows {len(counts)} of {devices} interfaces")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A launch asking for more ENA queues on an interface than the type's per-interface maximum is
    refused with InvalidParameterValue and starts nothing; a launch at the maximum, beside a second
    interface below the type default, succeeds and each attachment reports the count it was given.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enaq-")

    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16", TagSpecifications=_tag_specs(["vpc"], name, name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned an id shaped {vpc[:4]!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.71.1.0/24",
        AvailabilityZone=_usable_zone(ec2),
        TagSpecifications=_tag_specs(["subnet"], name, name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_subnet(ec2, subnet), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"CreateSubnet returned an id shaped {subnet[:7]!r}"
    )
    image = _latest_al2023(ec2)

    over = _MAX_QUEUES * 2  # the next power of two above the maximum
    refused_attempt = f"{name}-over"
    try:
        resp = _launch(ec2, image, subnet, [over], name, refused_attempt)
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        for inst in resp["Instances"]:
            ctx.on_cleanup(lambda iid=inst["InstanceId"]: _terminate(ec2, iid))
        raise AssertionError(
            f"a launch with EnaQueueCount={over} on {_TYPE} was accepted: "
            f"{[i['InstanceId'][:2] for i in resp['Instances']]!r}"
        )
    assert err["Code"] == "InvalidParameterValue", f"over-maximum launch gave {err!r}"
    expected = (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_MAX_QUEUES}"
    )
    assert err["Message"] == expected, f"over-maximum launch message was {err['Message']!r}"

    accepted_attempt = f"{name}-max"
    resp = _launch(ec2, image, subnet, [_MAX_QUEUES, _BELOW_DEFAULT], name, accepted_attempt)
    instance_id = resp["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"launch returned an instance id shaped {instance_id[:2]!r}"
    )
    # The tag read finds the accepted launch, so its empty answer for the refused one is meaningful.
    deadline = time.monotonic() + 60
    found = [i["InstanceId"] for i in _instances_tagged(ec2, accepted_attempt)]
    while not found and time.monotonic() < deadline:
        time.sleep(2)
        found = [i["InstanceId"] for i in _instances_tagged(ec2, accepted_attempt)]
    assert found == [instance_id], f"the accepted launch's tag read found {len(found)} instance(s)"
    leaked = _instances_tagged(ec2, refused_attempt)
    assert leaked == [], f"the refused launch left {len(leaked)} instance(s) behind"

    counts = _queue_counts(ec2, instance_id, 2, 120)
    assert counts == {0: _MAX_QUEUES, 1: _BELOW_DEFAULT}, (
        f"the interfaces report EnaQueueCount by device {counts!r}, "
        f"expected {{0: {_MAX_QUEUES}, 1: {_BELOW_DEFAULT}}}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
