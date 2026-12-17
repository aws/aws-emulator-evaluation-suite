"""m6in-8xlarge-ena-queue-count-above-32-per-interface-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6in-8xlarge-ena-queue-count-above-32-per-interface-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the per-interface ENA queue maximum asserted is specific to this type
_TYPE = "m6in.8xlarge"
_MAX_PER_INTERFACE = 32
_DEFAULT_PER_INTERFACE = 16
_AMI_NAME = "al2023-ami-2023.*-kernel-6.1-x86_64"
_LIVE = ["pending", "running", "shutting-down", "stopping", "stopped"]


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


def _refused_launch(ctx, ec2, spec):
    """The ClientError a launch raises; a successful launch is terminated in cleanup and fails."""
    try:
        result = ec2.run_instances(**spec)
    except ClientError as exc:
        return exc
    ids = [i["InstanceId"] for i in result["Instances"]]
    for wrong_id in ids:
        ctx.on_cleanup(_teardown(lambda w=wrong_id: _terminate(ec2, w),
                                 "InvalidInstanceID.NotFound"))
    raise AssertionError(f"expected a refused launch, but it started {len(ids)} instance(s)")


def _retry_dependency(fn) -> None:
    """Run a network delete, waiting out a DependencyViolation from released interfaces."""
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _terminate(ec2, instance_id: str) -> None:
    """Terminate one instance and wait until EC2 reports it terminated."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    deadline = time.monotonic() + 480
    state = None
    while time.monotonic() < deadline:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = reservations[0]["Instances"][0]["State"]["Name"] if reservations else "terminated"
        if state == "terminated":
            return
        time.sleep(2)
    raise AssertionError(f"instance still {state!r} after terminating it")


def _tagged(ec2, marker: str) -> list[dict]:
    """Every instance not yet terminated that carries ``marker`` as its sim2real tag."""
    found = []
    for page in ec2.get_paginator("describe_instances").paginate(Filters=[
        {"Name": "tag:sim2real", "Values": [marker]},
        {"Name": "instance-state-name", "Values": _LIVE},
    ]):
        for reservation in page["Reservations"]:
            found.extend(reservation["Instances"])
    return found


def _launch_spec(ami, subnet_id, marker, queues):
    return {
        "ImageId": ami, "InstanceType": _TYPE, "MinCount": 1, "MaxCount": 1,
        "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet_id,
                               "EnaQueueCount": queues}],
        "TagSpecifications": [
            {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": marker}]}
            for kind in ("instance", "volume", "network-interface")
        ],
    }


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """On m6in.8xlarge an interface launches with 32 ENA queues, the per-interface maximum, and
    reads back 32; asking for 33 is refused with InvalidParameterValue and launches nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    accepted_tag = ctx.unique_name("sim2real-ena32-")
    refused_tag = ctx.unique_name("sim2real-ena33-")
    net_tag = [{"Key": "sim2real", "Value": accepted_tag}]

    card = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"]
    assert card.get("FlexibleEnaQueuesSupport") == "supported", (
        f"{_TYPE} FlexibleEnaQueuesSupport is {card.get('FlexibleEnaQueuesSupport')!r}"
    )
    card0 = [c for c in card["NetworkCards"] if c["NetworkCardIndex"] == 0]
    assert len(card0) == 1, f"{_TYPE} network cards: {card['NetworkCards']!r}"
    limits = (card0[0].get("DefaultEnaQueueCountPerInterface"),
              card0[0].get("MaximumEnaQueueCountPerInterface"))
    assert limits == (_DEFAULT_PER_INTERFACE, _MAX_PER_INTERFACE), (
        f"{_TYPE} card 0 (default, maximum) ENA queues per interface are {limits!r}, "
        f"expected {(_DEFAULT_PER_INTERFACE, _MAX_PER_INTERFACE)!r}"
    )

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.64.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": net_tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id)),
                             "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.64.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": net_tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(
        lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
        "InvalidSubnetID.NotFound"))

    images = []
    for page in ec2.get_paginator("describe_images").paginate(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": [_AMI_NAME]},
                 {"Name": "state", "Values": ["available"]}],
    ):
        images.extend(page["Images"])
    assert images, f"no available Amazon-owned image matches {_AMI_NAME!r}"
    ami = max(images, key=lambda i: i["CreationDate"])["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"image id has an unexpected form: {ami!r}"

    launched = ec2.run_instances(**_launch_spec(ami, subnet_id, accepted_tag, _MAX_PER_INTERFACE))
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id: {instance_id!r}"

    seen: list = []
    deadline = time.monotonic() + 180
    while True:
        seen = [
            (i["InstanceId"], [n.get("Attachment", {}).get("EnaQueueCount")
                               for n in i.get("NetworkInterfaces", [])])
            for i in _tagged(ec2, accepted_tag)
        ]
        if seen == [(instance_id, [_MAX_PER_INTERFACE])] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == [(instance_id, [_MAX_PER_INTERFACE])], (
        f"the instance launched with {_MAX_PER_INTERFACE} ENA queues reads back as {seen!r}"
    )

    over = _MAX_PER_INTERFACE + 1
    exc = _refused_launch(ctx, ec2, _launch_spec(ami, subnet_id, refused_tag, over))
    err = exc.response["Error"]
    status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
    assert (status, err["Code"]) == (400, "InvalidParameterValue"), (
        f"{over} ENA queues on {_TYPE} answered {status} {err['Code']!r}: {err.get('Message')!r}"
    )
    expected = ("The ENA queue count for an interface on network card 0 exceeds the maximum "
                f"allowed value of {_MAX_PER_INTERFACE}")
    assert err["Message"] == expected, f"refusal message was {err['Message']!r}"

    stray = [i["InstanceId"] for i in _tagged(ec2, refused_tag)]
    for stray_id in stray:
        ctx.on_cleanup(_teardown(lambda s=stray_id: _terminate(ec2, s),
                                 "InvalidInstanceID.NotFound"))
    assert stray == [], f"the refused launch still left instances: {len(stray)} found"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
