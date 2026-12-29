"""stopped-instance-unrecognized-instance-type-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stopped-instance-unrecognized-instance-type-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_LAUNCH_TYPE = "t3.micro"
_RESIZED_TYPE = "t3.nano"
_UNKNOWN_TYPE = "t3.notarealsize"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _labels(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _wait_for(read, done, *, label: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``label`` and the last value when time runs out."""
    stop_at = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= stop_at:
            raise AssertionError(f"{label}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _state_of(ec2, instance_id: str) -> str:
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        # A just-launched instance id may not be readable yet.
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-yet-visible"
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else "not-yet-visible"


def _zone_offering(ec2, instance_type: str) -> str:
    offers = set()
    for page in ec2.get_paginator("describe_instance_type_offerings").paginate(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}]):
        offers |= {o["Location"] for o in page["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offers)
    assert zones, f"no available zone in this region offers {instance_type!r}: {sorted(offers)!r}"
    return zones[0]


def _type_attribute(ec2, instance_id: str) -> str:
    return ec2.describe_instance_attribute(
        InstanceId=instance_id, Attribute="instanceType")["InstanceType"]["Value"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stopped instance accepts a real instance type but refuses an unrecognized one with
    InvalidParameterValue naming the type, and the refused value never replaces the accepted one.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyInstanceAttribute.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/change-instance-type-of-ebs-backed-instance.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-badtype-")
    image_id = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    zone = _zone_offering(ec2, _LAUNCH_TYPE)

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/24",
                            TagSpecifications=_labels("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.0.0/25", AvailabilityZone=zone,
                                  TagSpecifications=_labels("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))

    instance_id = ec2.run_instances(
        ImageId=image_id, InstanceType=_LAUNCH_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_labels("instance", label) + _labels("volume", label),
    )["Instances"][0]["InstanceId"]

    def _terminate(i=instance_id) -> None:
        ec2.terminate_instances(InstanceIds=[i])
        _wait_for(lambda: _state_of(ec2, i), lambda s: s == "terminated",
                  label="instance termination", budget_s=240)

    ctx.on_cleanup(_teardown(_terminate, "InvalidInstanceID.NotFound"))

    _wait_for(lambda: _state_of(ec2, instance_id), lambda s: s == "running",
              label="instance launch", budget_s=300)
    ec2.stop_instances(InstanceIds=[instance_id])
    _wait_for(lambda: _state_of(ec2, instance_id), lambda s: s == "stopped",
              label="instance stop", budget_s=480)

    # The control: a real type is accepted on the same stopped instance.
    ec2.modify_instance_attribute(InstanceId=instance_id, InstanceType={"Value": _RESIZED_TYPE})
    resized = _wait_for(lambda: _type_attribute(ec2, instance_id),
                        lambda t: t == _RESIZED_TYPE, label="accepted resize", budget_s=60)
    assert resized == _RESIZED_TYPE, f"instanceType reads {resized!r} after the accepted resize"

    got = _refusal(lambda: ec2.modify_instance_attribute(
        InstanceId=instance_id, InstanceType={"Value": _UNKNOWN_TYPE}))
    assert got == ("InvalidParameterValue",
                   f"The following supplied instance types do not exist: [{_UNKNOWN_TYPE}]"), (
        f"ModifyInstanceAttribute with an unrecognized type answered {got!r}")

    after_attr = _type_attribute(ec2, instance_id)
    after = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert (after_attr, after["InstanceType"], after["State"]["Name"]) == (
        _RESIZED_TYPE, _RESIZED_TYPE, "stopped"), (
        "after the refused change the instance reads "
        f"{(after_attr, after['InstanceType'], after['State']['Name'])!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
