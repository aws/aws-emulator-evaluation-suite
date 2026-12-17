"""m8i-flex-16xlarge-ena-queue-count-over-interface-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8i-flex-16xlarge-ena-queue-count-over-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_SMALL = "m8i-flex.large"
# large-instance: the type is only set on a stopped instance, which is never started at this size
_BIG = "m8i-flex.16xlarge"
_IFACE_MAX = 32
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 120.0)))


def _instance(ec2, iid: str) -> dict:
    return ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]


def _until_state(ctx, ec2, iid: str, want: str) -> dict:
    end = _deadline(ctx, _WAIT_S)
    state = None
    while True:
        try:
            inst = _instance(ec2, iid)
            state = inst["State"]["Name"]
        except ClientError as exc:
            # A just-launched id can take a moment to become readable.
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if state == want:
            return inst
        if time.monotonic() > end:
            raise AssertionError(f"instance stayed {state!r}, never {want!r}")
        time.sleep(2)


def _settle(ctx, read, ok, what: str):
    """Poll ``read()`` until ``ok`` holds for its value; return that value."""
    end = _deadline(ctx, 180.0)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


def _terminate(ec2, iid: str) -> None:
    """Terminate and wait for it, so the subnet and VPC can go afterwards."""
    ec2.terminate_instances(InstanceIds=[iid])
    end = time.monotonic() + _WAIT_S
    while _instance(ec2, iid)["State"]["Name"] != "terminated":
        if time.monotonic() > end:
            raise AssertionError(f"instance not terminated within {_WAIT_S}s")
        time.sleep(2)


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _primary_attachment(inst: dict) -> dict:
    eni = next(n for n in inst["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0)
    return eni


@tags("axis:rejection", "cap:c1", "cap:c4", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m8i-flex.16xlarge an attached interface takes 32 ENA queues, its per-interface maximum,
    and ModifyNetworkInterfaceAttribute refuses 33 and 64 with InvalidParameterValue, keeping 32.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enaq-")

    offered: dict[str, set[str]] = {}
    for kind in (_SMALL, _BIG):
        offers = ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [kind]}])["InstanceTypeOfferings"]
        offered[kind] = {o["Location"] for o in offers}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered[_SMALL] & offered[_BIG])
    assert zones, f"no available zone offers both {_SMALL} and {_BIG}: {offered!r}"

    vpc = ec2.create_vpc(CidrBlock="10.64.0.0/24",
                         TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.64.0.0/26", AvailabilityZone=zones[0],
                               TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    launched = ec2.run_instances(
        ImageId=_IMAGE, InstanceType=_SMALL, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=_tagged("instance", name) + _tagged("volume", name)
        + _tagged("network-interface", name))
    iid = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, iid), "InvalidInstanceID.NotFound"))

    _until_state(ctx, ec2, iid, "running")
    ec2.stop_instances(InstanceIds=[iid])
    _until_state(ctx, ec2, iid, "stopped")
    ec2.modify_instance_attribute(InstanceId=iid, InstanceType={"Value": _BIG})
    resized = _settle(ctx, lambda: _instance(ec2, iid), lambda i: i["InstanceType"] == _BIG,
                      f"the stopped instance never reported type {_BIG!r}")
    eni = _primary_attachment(resized)
    eni_id, att_id = eni["NetworkInterfaceId"], eni["Attachment"]["AttachmentId"]

    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id,
        Attachment={"AttachmentId": att_id, "EnaQueueCount": _IFACE_MAX})
    _settle(ctx, lambda: _primary_attachment(_instance(ec2, iid))["Attachment"].get("EnaQueueCount"),
            lambda n: n == _IFACE_MAX,
            f"after setting {_IFACE_MAX} queues the attachment never reported EnaQueueCount {_IFACE_MAX}")

    over = _IFACE_MAX + 1
    got = _refused(lambda: ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id,
        Attachment={"AttachmentId": att_id, "EnaQueueCount": over}))
    assert got == ("InvalidParameterValue", "The ENA queue count specified must be a power of 2"), (
        f"setting {over} queues on {_BIG} answered {got!r}")

    doubled = _IFACE_MAX * 2
    got = _refused(lambda: ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id,
        Attachment={"AttachmentId": att_id, "EnaQueueCount": doubled}))
    assert got == ("InvalidParameterValue", (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_IFACE_MAX}")), (
        f"setting {doubled} queues on {_BIG} answered {got!r}")

    after = _primary_attachment(_instance(ec2, iid))["Attachment"].get("EnaQueueCount")
    assert after == _IFACE_MAX, (
        f"the refused changes left EnaQueueCount {after!r}, expected {_IFACE_MAX}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
