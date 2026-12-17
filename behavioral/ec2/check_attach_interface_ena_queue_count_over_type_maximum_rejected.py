"""attach-interface-ena-queue-count-over-type-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-interface-ena-queue-count-over-type-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8i.large"
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE_MAX = 2
_BELOW_DEFAULT = 1  # the type defaults to 2 per interface, so only a set count gives 1


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait(read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 2 s; raise when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up after {budget_s:.0f}s waiting for {what}; saw {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _cap(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 150.0))


def _state(ec2, iid: str):
    """The instance's state name, or None while a new id is not yet visible."""
    try:
        res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0]["State"]["Name"]


def _eni(ec2, eni_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]


def _delete_eni(ec2, eni_id: str, budget_s: float) -> None:
    """Delete the interface once termination has released it."""
    _wait(lambda: _eni(ec2, eni_id)["Status"], lambda s: s == "available",
          "the interface to be released", budget_s)
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _end_instance(ec2, iid: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    _wait(lambda: _state(ec2, iid), lambda s: s == "terminated", "termination", budget_s)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Attaching an interface to a running instance refuses an ENA queue count above the
    instance type's per-interface maximum and leaves the interface detached; a count below the
    type's default is accepted and the instance reports the interface with that count.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-behav-enatt-")
    tags_ = [{"Key": "sim2real", "Value": label}]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.93.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags_}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.93.16.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))

    # Created before the instance so that its delete runs after the instance is terminated.
    eni_id = ec2.create_network_interface(
        SubnetId=subnet, Description=label,
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": tags_}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: _delete_eni(ec2, eni_id, _cap(ctx, 300.0)),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"interface id has an odd form: {eni_id!r}"

    iid = ec2.run_instances(
        ImageId=_AMI, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[{"ResourceType": r, "Tags": tags_}
                           for r in ("instance", "volume", "network-interface")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _end_instance(ec2, iid, _cap(ctx, 600.0)),
                             "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", iid), f"instance id has an odd form: {iid!r}"
    _wait(lambda: _state(ec2, iid), lambda s: s == "running", "the instance to run",
          _cap(ctx, 600.0))

    over = _TYPE_MAX * 2  # the next power of 2, so only the maximum is broken
    got = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=iid, DeviceIndex=1, EnaQueueCount=over))
    assert got == ("InvalidParameterValue",
                   "The ENA queue count for an interface on network card 0 exceeds the "
                   f"maximum allowed value of {_TYPE_MAX}"), (
        f"attaching with {over} ENA queues gave {got!r}")
    left_alone = _eni(ec2, eni_id)
    assert left_alone["Status"] == "available" and "Attachment" not in left_alone, (
        f"after the refused attach the interface is {left_alone['Status']!r} "
        f"with attachment {left_alone.get('Attachment')!r}")

    attach_id = ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=iid, DeviceIndex=1, EnaQueueCount=_BELOW_DEFAULT,
    )["AttachmentId"]
    assert re.fullmatch(r"eni-attach-[0-9a-f]{8,17}", attach_id), (
        f"attachment id has an odd form: {attach_id!r}")

    def by_device():
        inst = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
        return {n["Attachment"]["DeviceIndex"]: (n["NetworkInterfaceId"], n["Attachment"])
                for n in inst["NetworkInterfaces"]}

    seen = _wait(by_device, lambda m: m.get(1, (None, {}))[1].get("Status") == "attached",
                 "the interface to attach", _cap(ctx, 180.0))
    eni_seen, att = seen[1]
    assert (eni_seen, att["AttachmentId"], att.get("EnaQueueCount")) == (
        eni_id, attach_id, _BELOW_DEFAULT), (
        f"device 1 reports {att!r}, expected the created interface under the returned "
        f"attachment with {_BELOW_DEFAULT} ENA queue")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
