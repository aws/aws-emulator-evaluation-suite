"""m8gn-4xlarge-ena-queue-count-above-sixteen-per-interface-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8gn-4xlarge-ena-queue-count-above-sixteen-per-interface-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8gn.4xlarge"
_PER_INTERFACE_MAX = 16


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _zone_for(ec2, instance_type: str) -> str:
    """An available zone of this region that offers ``instance_type``."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [instance_type]}],
    )["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {instance_type!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _latest_al2023(ec2, arch: str) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": [f"al2023-ami-2023.*-kernel-6.1-{arch}"]},
                 {"Name": "architecture", "Values": [arch]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert images, f"no Amazon Linux 2023 {arch} image is published in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _instances(ec2, instance_id: str) -> list[dict]:
    """The instance's DescribeInstances rows; empty while the new id is not yet readable."""
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return []
        raise
    return [i for r in res for i in r["Instances"]]


def _terminate(ec2, instance_id: str, budget_s: float = 420.0) -> None:
    """Terminate the instance and poll until it reads terminated, so its interface is released."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + budget_s
    while True:
        rows = _instances(ec2, instance_id)
        if rows and rows[0]["State"]["Name"] == "terminated":
            return
        if time.monotonic() > deadline:
            states = [r["State"]["Name"] for r in rows]
            raise AssertionError(f"instance not terminated after {budget_s}s: {states!r}")
        time.sleep(2)


def _named_instances(ec2, name: str, expect: set, budget_s: float = 120.0) -> set:
    """Ids of the instances tagged ``name``, polled until ``expect`` is among them."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = ec2.get_paginator("describe_instances").paginate(
            Filters=[{"Name": "tag:sim2real", "Values": [name]}])
        ids = {i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]}
        if expect <= ids or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _attached_queue_count(ec2, instance_id: str, budget_s: float = 120.0):
    """The primary interface's attachment EnaQueueCount once DescribeInstances reports it."""
    deadline = time.monotonic() + budget_s
    while True:
        nics = [n for i in _instances(ec2, instance_id) for n in i.get("NetworkInterfaces", [])]
        primary = [n for n in nics if n.get("Attachment", {}).get("DeviceIndex") == 0]
        if primary and "EnaQueueCount" in primary[0]["Attachment"]:
            return primary[0]["Attachment"]["EnaQueueCount"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no primary attachment EnaQueueCount after {budget_s}s: {nics!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """An m8gn.4xlarge interface takes at most 16 ENA queues: RunInstances launches with 16,
    refuses 17 with the per-interface maximum, and the refused request launches nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enaq-")

    info = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]
    card = info["NetworkInfo"]["NetworkCards"][0]
    assert card["MaximumEnaQueueCountPerInterface"] == _PER_INTERFACE_MAX, (
        f"{_TYPE} reports a per-interface maximum of "
        f"{card.get('MaximumEnaQueueCountPerInterface')!r}, expected {_PER_INTERFACE_MAX}"
    )
    arch = info["ProcessorInfo"]["SupportedArchitectures"][0]
    zone = _zone_for(ec2, _TYPE)
    image = _latest_al2023(ec2, arch)

    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16",
                         TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.77.1.0/24", AvailabilityZone=zone,
                               TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    def launch(queues: int):
        return ec2.run_instances(
            ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet,
                                "EnaQueueCount": queues, "DeleteOnTermination": True}],
            TagSpecifications=_tagged("instance", name) + _tagged("volume", name)
            + _tagged("network-interface", name),
        )

    reservation = launch(_PER_INTERFACE_MAX)
    instance = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda iid=instance: _terminate(ec2, iid),
                             "InvalidInstanceID.NotFound"))
    got = _attached_queue_count(ec2, instance)
    assert got == _PER_INTERFACE_MAX, (
        f"the interface launched with {_PER_INTERFACE_MAX} ENA queues reports {got!r}"
    )

    over = _PER_INTERFACE_MAX + 1
    refused = _refusal(lambda: launch(over))
    expected = (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    )
    assert refused == expected, f"EnaQueueCount {over} on {_TYPE} gave {refused!r}, expected {expected!r}"

    launched = _named_instances(ec2, name, {instance})
    assert launched == {instance}, (
        f"instances carrying this check's name: {len(launched)}, expected only the accepted launch"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
