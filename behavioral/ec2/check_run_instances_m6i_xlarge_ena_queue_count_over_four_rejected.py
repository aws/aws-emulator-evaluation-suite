"""run-instances-m6i-xlarge-ena-queue-count-over-four-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-m6i-xlarge-ena-queue-count-over-four-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m6i.xlarge"
_PER_INTERFACE_MAX = 4
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``, pausing 2 s between reads; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _instances_tagged(ec2, key: str, value: str) -> list[dict]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": f"tag:{key}", "Values": [value]}]
    )
    return [i for page in pages for r in page["Reservations"] for i in r["Instances"]]


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the instance and wait for it to reach terminated, so its subnet can go."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0][
            "State"
        ]["Name"],
        lambda s: s == "terminated",
        budget_s=300,
        what=f"instance {instance_id} terminated",
    )


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out an interface the terminated instance still releases."""
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 * 2**attempt, 20))


def _zone_offering(ec2, instance_type: str) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {instance_type}; offerings were {sorted(offered)!r}"
    return usable[0]


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c5",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An m6i.xlarge launch takes at most 4 ENA queues on an interface: 4 launches and reads back
    as the attachment's EnaQueueCount, 5 is refused with the maximum named and launches nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enaq-m6i-")

    card = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"][
        "NetworkCards"
    ][0]
    assert card.get("MaximumEnaQueueCountPerInterface") == _PER_INTERFACE_MAX, (
        f"{_TYPE} card 0 reports MaximumEnaQueueCountPerInterface "
        f"{card.get('MaximumEnaQueueCountPerInterface')!r}, expected {_PER_INTERFACE_MAX}"
    )

    tag_list = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.94.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")
    )
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.94.1.0/24",
        AvailabilityZone=_zone_offering(ec2, _TYPE),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda s=subnet_id: _delete_subnet(ec2, s), "InvalidSubnetID.NotFound")
    )

    def launch(queues: int) -> dict:
        return ec2.run_instances(
            ImageId=_IMAGE,
            InstanceType=_TYPE,
            MinCount=1,
            MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": queues}],
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": tag_list},
                {"ResourceType": "volume", "Tags": tag_list},
                {"ResourceType": "network-interface", "Tags": tag_list},
            ],
        )

    over = _PER_INTERFACE_MAX + 1
    try:
        got = _refusal(lambda: launch(over))
    finally:
        for stray in _instances_tagged(ec2, "sim2real", marker):
            ctx.on_cleanup(
                _teardown(
                    lambda i=stray["InstanceId"]: _terminate(ec2, i), "InvalidInstanceID.NotFound"
                )
            )
    assert got == (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    ), f"a launch with {over} ENA queues on {_TYPE} answered {got!r}"
    stray = _instances_tagged(ec2, "sim2real", marker)
    assert stray == [], f"the refused launch left {len(stray)} instance(s) carrying its tag"

    instance_id = launch(_PER_INTERFACE_MAX)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda i=instance_id: _terminate(ec2, i), "InvalidInstanceID.NotFound")
    )
    assert instance_id.startswith("i-") and len(instance_id) in (10, 19), (
        f"RunInstances returned instance id of shape {len(instance_id)} chars"
    )

    def read_instance() -> dict:
        # A new instance id may answer not-found to DescribeInstances until it propagates.
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            return {}
        return found[0]["Instances"][0] if found else {}

    inst = _until(
        read_instance,
        lambda i: i.get("State", {}).get("Name") == "running",
        budget_s=420,
        what=f"instance launched with {_PER_INTERFACE_MAX} ENA queues running",
    )
    nics = inst["NetworkInterfaces"]
    assert len(nics) == 1, f"expected one interface on the instance, got {len(nics)}"
    attachment = nics[0]["Attachment"]
    assert attachment["DeviceIndex"] == 0 and attachment.get("NetworkCardIndex", 0) == 0, (
        f"primary interface attached at device {attachment['DeviceIndex']!r}, "
        f"card {attachment.get('NetworkCardIndex')!r}"
    )
    assert attachment.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the primary interface reads back EnaQueueCount {attachment.get('EnaQueueCount')!r}, "
        f"expected the {_PER_INTERFACE_MAX} it was launched with"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
