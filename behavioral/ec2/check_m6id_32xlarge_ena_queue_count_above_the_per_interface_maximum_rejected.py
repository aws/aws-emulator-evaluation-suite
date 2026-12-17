"""m6id-32xlarge-ena-queue-count-above-the-per-interface-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6id-32xlarge-ena-queue-count-above-the-per-interface-maximum-rejected"
GROUP = "limits"
SERVICES = ["ec2"]

# large-instance: only dry runs and one refused launch; one that starts is terminated
_TYPE = "m6id.32xlarge"
_CONTROL_TYPE = "t3.nano"
_DRY_RUN_OK = "Request would have succeeded, but DryRun flag is set."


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


def _dry_run_answer(ec2, **launch) -> tuple[str, str]:
    """Code and message of a dry-run launch; a launch that really happens is undone and raises."""
    try:
        out = ec2.run_instances(DryRun=True, **launch)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    launched = [i["InstanceId"] for i in out.get("Instances", [])]
    if launched:
        ec2.terminate_instances(InstanceIds=launched)
    raise AssertionError(f"the dry-run launch was carried out: {len(launched)} instance(s) started")


def _real_launch_refusal(ec2, **launch) -> tuple[str, str]:
    """Code and message of a launch sent for real; one that starts is terminated, then raises."""
    try:
        out = ec2.run_instances(**launch)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    launched = [i["InstanceId"] for i in out.get("Instances", [])]
    if launched:
        ec2.terminate_instances(InstanceIds=launched)
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=launched, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )
    raise AssertionError(f"the launch was accepted: {len(launched)} instance(s) started")


def _zone_offering(ec2, *instance_types: str) -> str:
    offered = None
    for instance_type in instance_types:
        here = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [instance_type]}],
            )["InstanceTypeOfferings"]
        }
        offered = here if offered is None else offered & here
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers all of {instance_types!r}"
    return usable[0]


def _amazon_linux_image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available Amazon Linux 2023 x86_64 image was listed"
    image = max(images, key=lambda i: i["CreationDate"])["ImageId"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), (
        f"the newest image has an ImageId of length {len(image)} that is not ami- and hex"
    )
    return image


def _instances_tagged(ec2, value: str) -> list[str]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [value]}]
    )
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _await_tagged(ctx, ec2, value: str) -> list[str]:
    """The tag read, repeated within the run's remaining time until it lists an instance."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        found = _instances_tagged(ec2, value)
        if found or time.monotonic() >= deadline:
            return found
        time.sleep(2)


def _terminate(ctx, ec2, instance_id: str) -> None:
    """Terminate one instance and wait, within the run's remaining time, until it is gone."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    left = ctx.time_left()
    cap = 300.0 if left is None else max(5.0, min(300.0, left - 30.0))
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": int(cap // 2)}
    )


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances on m6id.32xlarge accepts an interface with as many ENA queues as the type's
    published per-interface maximum and refuses twice that with InvalidParameterValue, starting
    no instance.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enaq-")
    labels = [{"Key": "sim2real", "Value": name}, {"Key": "Name", "Value": name}]

    card = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"]
    assert card.get("FlexibleEnaQueuesSupport") == "supported", (
        f"{_TYPE} reports FlexibleEnaQueuesSupport {card.get('FlexibleEnaQueuesSupport')!r}"
    )
    per_interface = card["NetworkCards"][0].get("MaximumEnaQueueCountPerInterface")
    assert isinstance(per_interface, int) and per_interface > 0, (
        f"{_TYPE} publishes {per_interface!r} as its ENA queues per interface"
    )
    # Queue counts are powers of 2, so the next count a caller could ask for is twice the maximum.
    over_count = 2 * per_interface

    zone = _zone_offering(ec2, _TYPE, _CONTROL_TYPE)
    vpc = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), (
        f"CreateVpc returned a VpcId of length {len(vpc)} that is not vpc- and hex"
    )
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.63.4.0/24",
        AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"CreateSubnet returned a SubnetId of length {len(subnet)} that is not subnet- and hex"
    )
    image = _amazon_linux_image(ec2)

    # One smallest instance under the same tags shows the tag read finds what this run launches.
    control = ec2.run_instances(
        ImageId=image,
        InstanceType=_CONTROL_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": labels},
            {"ResourceType": "volume", "Tags": labels},
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda: _terminate(ctx, ec2, control), "InvalidInstanceID.NotFound")
    )
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", control), (
        f"RunInstances returned an InstanceId of length {len(control)} that is not i- and hex"
    )
    before = _await_tagged(ctx, ec2, name)
    assert before == [control], (
        f"the tag read lists {len(before)} instance(s) beside the one launched under the tag"
    )

    def request(queues: int) -> dict:
        return {
            "ImageId": image,
            "InstanceType": _TYPE,
            "MinCount": 1,
            "MaxCount": 1,
            "NetworkInterfaces": [
                {"DeviceIndex": 0, "NetworkCardIndex": 0, "SubnetId": subnet,
                 "EnaQueueCount": queues}
            ],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": labels}],
        }

    at_limit = _dry_run_answer(ec2, **request(per_interface))
    assert at_limit == ("DryRunOperation", _DRY_RUN_OK), (
        f"{per_interface} queues on one interface answered {at_limit!r}"
    )

    over = _real_launch_refusal(ec2, **request(over_count))
    expected = (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {per_interface}"
    )
    assert over == ("InvalidParameterValue", expected), (
        f"{over_count} queues on one interface answered {over!r}"
    )

    after = _instances_tagged(ec2, name)
    assert after == [control], (
        f"{len(after)} instance(s) carry the run's tag after the refusal, not only the one launched"
    )

    again = _dry_run_answer(ec2, **request(per_interface))
    assert again == ("DryRunOperation", _DRY_RUN_OK), (
        f"the maximum answered {again!r} after the refusal"
    )
    _terminate(ctx, ec2, control)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
