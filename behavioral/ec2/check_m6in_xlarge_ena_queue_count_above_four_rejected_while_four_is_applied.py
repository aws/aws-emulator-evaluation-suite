"""m6in-xlarge-ena-queue-count-above-four-rejected-while-four-is-applied."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6in-xlarge-ena-queue-count-above-four-rejected-while-four-is-applied"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m6in.xlarge"
_MAX_PER_INTERFACE = 4
# The smallest count above the maximum that is still a power of 2, so only the maximum is broken.
_OVER = 8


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tagged(rtype: str, marker: str):
    return [{"ResourceType": rtype, "Tags": [{"Key": "sim2real", "Value": marker}]}]


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image was listed"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_for(ec2, itype: str) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}],
    )["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {itype!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _instances_tagged(ec2, marker: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}]
    )
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]
            if i["State"]["Name"] != "terminated"]


def _state(ec2, instance_id: str):
    """The instance's state name, or None while DescribeInstances does not list it."""
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None, {}
        raise
    inst = res[0]["Instances"][0] if res and res[0]["Instances"] else {}
    return inst.get("State", {}).get("Name"), inst


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + 420
    while True:
        name, _ = _state(ec2, instance_id)
        if name in (None, "terminated"):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {name!r} 420s after TerminateInstances")
        time.sleep(2)


def _delete_subnet(ec2, subnet_id: str) -> None:
    # A terminated instance's interface can take a moment to release the subnet.
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _primary_attachment(ec2, instance_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        _, inst = _state(ec2, instance_id)
        enis = [n for n in inst.get("NetworkInterfaces", [])
                if n.get("Attachment", {}).get("DeviceIndex") == 0]
        if inst.get("State", {}).get("Name") == "running" and enis:
            return enis[0]["Attachment"]
        if time.monotonic() > deadline:
            raise AssertionError(
                f"instance did not reach running with its primary interface within {budget_s}s; "
                f"state {inst.get('State')!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An m6in.xlarge interface takes at most 4 ENA queues: 4 is applied to the launched
    instance, and 8 is refused with InvalidParameterValue and launches nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enaq-")
    refused_marker = ctx.unique_name("sim2real-enaq-over-")

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16",
                            TagSpecifications=_tagged("vpc", marker))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.1.0/24", AvailabilityZone=_zone_for(ec2, _TYPE),
        TagSpecifications=_tagged("subnet", marker),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet_id))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}"
    image_id = _latest_al2023(ec2)

    def launch(count: int, tag_value: str):
        return ec2.run_instances(
            ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                                "EnaQueueCount": count, "DeleteOnTermination": True}],
            TagSpecifications=_tagged("instance", tag_value) + _tagged("volume", tag_value)
            + _tagged("network-interface", tag_value),
        )

    def refused_launch():
        out = launch(_OVER, refused_marker)
        for inst in out.get("Instances", []):
            ctx.on_cleanup(lambda i=inst["InstanceId"]: _terminate(ec2, i))
        return out

    code, message = _refusal(refused_launch)
    assert code == "InvalidParameterValue", f"{_OVER} queues on {_TYPE} gave {code!r}: {message!r}"
    expected = ("The ENA queue count for an interface on network card 0 exceeds the maximum "
                f"allowed value of {_MAX_PER_INTERFACE}")
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    stray = _instances_tagged(ec2, refused_marker)
    assert stray == [], f"the refused launch left {len(stray)} instance(s): {stray!r}"

    instance_id = launch(_MAX_PER_INTERFACE, marker)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    assert instance_id.startswith("i-"), f"launch returned instance id {instance_id!r}"

    left = ctx.time_left()
    budget = 600.0 if left is None else max(30.0, min(600.0, left - 240.0))
    attachment = _primary_attachment(ec2, instance_id, budget)
    assert attachment.get("EnaQueueCount") == _MAX_PER_INTERFACE, (
        f"primary interface reports EnaQueueCount {attachment.get('EnaQueueCount')!r}, "
        f"expected {_MAX_PER_INTERFACE}"
    )
    assert attachment.get("NetworkCardIndex") == 0, (
        f"primary interface sits on network card {attachment.get('NetworkCardIndex')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
