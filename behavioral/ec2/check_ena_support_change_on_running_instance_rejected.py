"""ena-support-change-on-running-instance-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-support-change-on-running-instance-rejected"
GROUP = "instance-attributes"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what, budget_s=300.0):
    """Poll ``read`` until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s}s")
        time.sleep(2)


def _delete_retrying(fn, budget_s=240.0):
    """Delete a network object, waiting out DependencyViolation while the instance's ENI goes."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    fn()


def _al2023_image(ec2):
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "DescribeImages returned no Amazon Linux 2023 x86_64 image"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_offering(ec2, instance_type):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {instance_type}; offered in {sorted(offered)!r}"
    return zones[0]


def _ena(ec2, instance_id):
    found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return found[0]["Instances"][0].get("EnaSupport") if found else None


def _state(ec2, instance_id):
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else None


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """Changing enaSupport on a running instance is refused with IncorrectInstanceState and leaves
    the attribute as it was; once the instance is stopped the same change applies and reads back.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/enhanced-networking-ena.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ena-")
    tag = lambda kind: [  # noqa: E731
        {"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}
    ]

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=tag("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_retrying(lambda: ec2.delete_vpc(VpcId=vpc_id)), "InvalidVpcID.NotFound")
    )
    zone = _zone_offering(ec2, _TYPE)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.61.4.0/24", AvailabilityZone=zone, TagSpecifications=tag("subnet")
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _delete_retrying(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
            "InvalidSubnetID.NotFound",
        )
    )

    launched = ec2.run_instances(
        ImageId=_al2023_image(ec2),
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=tag("instance") + tag("volume"),
    )["Instances"][0]
    instance_id = launched["InstanceId"]

    def _terminate(iid=instance_id):
        ec2.terminate_instances(InstanceIds=[iid])
        _until(lambda: _state(ec2, iid), lambda s: s in (None, "terminated"), f"terminating {iid}")

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))
    assert instance_id.startswith("i-"), f"RunInstances returned instance id {instance_id!r}"

    _until(lambda: _state(ec2, instance_id), lambda s: s == "running", "waiting for running")
    before = _ena(ec2, instance_id)
    assert before is True, f"a {_TYPE} launched from an ENA-enabled image read enaSupport={before!r}"

    got = _refusal(
        lambda: ec2.modify_instance_attribute(InstanceId=instance_id, EnaSupport={"Value": False})
    )
    assert got == (
        "IncorrectInstanceState",
        f"The instance '{instance_id}' is not in the 'stopped' state.",
    ), f"changing enaSupport on a running instance answered {got!r}"
    after_refusal = _ena(ec2, instance_id)
    assert after_refusal is True, f"the refused change still moved enaSupport to {after_refusal!r}"

    ec2.stop_instances(InstanceIds=[instance_id])
    _until(lambda: _state(ec2, instance_id), lambda s: s == "stopped", "waiting for stopped")

    ec2.modify_instance_attribute(InstanceId=instance_id, EnaSupport={"Value": False})
    off = _until(lambda: _ena(ec2, instance_id), lambda v: v is False, "enaSupport after disabling")
    assert off is False, f"enaSupport read {off!r} after the change on a stopped instance"

    ec2.modify_instance_attribute(InstanceId=instance_id, EnaSupport={"Value": True})
    on = _until(lambda: _ena(ec2, instance_id), lambda v: v is True, "enaSupport after re-enabling")
    assert on is True, f"enaSupport read {on!r} after re-enabling it on a stopped instance"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
