"""m8i-32xlarge-ena-queue-count-past-interface-limit-rejected-and-default-restored."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8i-32xlarge-ena-queue-count-past-interface-limit-rejected-and-default-restored"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_START_TYPE = "m8i.large"
# large-instance: set only while the instance is stopped; it is terminated without being started
_RESIZED = "m8i.32xlarge"
_LIMIT = 128
_AL2023 = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    """Run ``undo``, treating only the named not-found codes as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """The (code, message) pair ``call`` is refused with; raises when it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _poll(ctx, read, done, cap_s: float, failure: str):
    """Read until ``done(value)``; the cap is held under the check's remaining time."""
    left = ctx.time_left()
    stop = time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 120.0)))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{failure}; last value {value!r}")
        time.sleep(2)


def _describe(ec2, iid: str):
    """The instance record, or None while a new id is not yet readable."""
    try:
        return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


def _state(inst) -> str | None:
    return inst["State"]["Name"] if inst else None


def _first_card_queues(inst) -> int | None:
    """EnaQueueCount on the device-index-0 attachment, None where the default applies."""
    for nic in inst["NetworkInterfaces"]:
        if nic["Attachment"]["DeviceIndex"] == 0:
            return nic["Attachment"].get("EnaQueueCount")
    raise AssertionError(f"no device-index-0 interface in {inst['NetworkInterfaces']!r}")


def _gone(ec2, iid: str) -> None:
    """Terminate, then wait for terminated so the subnet delete that follows can succeed."""
    ec2.terminate_instances(InstanceIds=[iid])
    stop = time.monotonic() + _INSTANCE_WAIT_S
    while _state(_describe(ec2, iid)) != "terminated":
        if time.monotonic() > stop:
            raise AssertionError(f"instance still not terminated after {_INSTANCE_WAIT_S}s")
        time.sleep(2)


def _tag_spec(resource_type: str, label: str) -> dict:
    return {"ResourceType": resource_type,
            "Tags": [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]}


@tags("axis:rejection", "cap:c1", "cap:c4", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stopped m8i.32xlarge interface accepts 128 ENA queues, refuses 129 and 256 with
    InvalidParameterValue, and DefaultEnaQueueCount clears the explicit count again.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-enalimit-")

    zones_for = {}
    for itype in (_START_TYPE, _RESIZED):
        rows = ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]
        zones_for[itype] = {r["Location"] for r in rows}
    live = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    usable = sorted(set(live) & zones_for[_START_TYPE] & zones_for[_RESIZED])
    assert usable, f"no available zone offers {_START_TYPE} and {_RESIZED}: {zones_for!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.77.0.0/24",
                            TagSpecifications=[_tag_spec("vpc", label)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.77.0.0/27", AvailabilityZone=usable[0],
        TagSpecifications=[_tag_spec("subnet", label)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    reservation = ec2.run_instances(
        ImageId=_AL2023, InstanceType=_START_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[_tag_spec(t, label) for t in ("instance", "volume", "network-interface")])
    iid = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _gone(ec2, iid), "InvalidInstanceID.NotFound"))

    _poll(ctx, lambda: _state(_describe(ec2, iid)), lambda s: s == "running", _INSTANCE_WAIT_S,
          "the new instance never reached running")
    ec2.stop_instances(InstanceIds=[iid])
    _poll(ctx, lambda: _state(_describe(ec2, iid)), lambda s: s == "stopped", _INSTANCE_WAIT_S,
          "the instance never reached stopped")
    ec2.modify_instance_attribute(InstanceId=iid, InstanceType={"Value": _RESIZED})
    inst = _poll(ctx, lambda: _describe(ec2, iid), lambda i: i["InstanceType"] == _RESIZED, 180.0,
                 f"the stopped instance never read back as {_RESIZED}")
    nic = next(n for n in inst["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0)
    nic_id, attachment = nic["NetworkInterfaceId"], nic["Attachment"]["AttachmentId"]

    def set_queues(**change):
        return ec2.modify_network_interface_attribute(
            NetworkInterfaceId=nic_id, Attachment={"AttachmentId": attachment, **change})

    set_queues(EnaQueueCount=_LIMIT)
    _poll(ctx, lambda: _first_card_queues(_describe(ec2, iid)), lambda q: q == _LIMIT, 180.0,
          f"the attachment never reported the {_LIMIT} queues it was given")

    one_past = _LIMIT + 1
    answer = _refusal(lambda: set_queues(EnaQueueCount=one_past))
    assert answer == (
        "InvalidParameterValue", "The ENA queue count specified must be a power of 2"), (
        f"{one_past} queues on {_RESIZED} answered {answer!r}")
    next_power = _LIMIT * 2
    answer = _refusal(lambda: set_queues(EnaQueueCount=next_power))
    assert answer == ("InvalidParameterValue",
                      "The ENA queue count for an interface on network card 0 exceeds the "
                      f"maximum allowed value of {_LIMIT}"), (
        f"{next_power} queues on {_RESIZED} answered {answer!r}")
    kept = _first_card_queues(_describe(ec2, iid))
    assert kept == _LIMIT, f"after both refusals the attachment holds {kept!r} queues, not {_LIMIT}"

    set_queues(DefaultEnaQueueCount=True)
    cleared = _poll(ctx, lambda: _first_card_queues(_describe(ec2, iid)), lambda q: q != _LIMIT,
                    180.0, "the reset to the default never replaced the explicit count")
    assert cleared is None, f"after the reset the attachment reports EnaQueueCount {cleared!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
