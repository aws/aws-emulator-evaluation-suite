"""ena-queue-counts-over-m8gn-16xlarge-limits-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-counts-over-m8gn-16xlarge-limits-rejected"
GROUP = "limits"
SERVICES = ["ec2"]

_LAUNCH_TYPE = "m8gn.medium"
_TARGET_TYPE = "m8gn.16xlarge"  # large-instance: set only while stopped, never started
_PER_INTERFACE_MAX = 64
_CARD_POOL = 256
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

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


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; back off from 2 s and raise when the budget ends."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f} s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 120.0))


def _tag_spec(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _state(ec2, instance_id: str) -> str:
    """The instance state; a launch not yet visible to reads answers ``absent``."""
    try:
        return _instance(ec2, instance_id)["State"]["Name"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "absent"
        raise


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(lambda: _state(ec2, instance_id), lambda s: s == "terminated",
           f"instance {instance_id} terminated", 600.0)


def _delete_eni(ec2, eni_id: str) -> None:
    """Detach the interface if it is still attached, wait until it is free, then delete it."""
    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    attachment = eni.get("Attachment")
    if attachment and attachment.get("Status") in ("attaching", "attached"):
        ec2.detach_network_interface(AttachmentId=attachment["AttachmentId"], Force=True)
    _until(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]["Status"],
        lambda s: s == "available", f"interface {eni_id} available", 300.0,
    )
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _queue_counts(ec2, instance_id: str) -> dict[int, int | None]:
    """Device index -> the EnaQueueCount its attachment reports (None when it uses the default)."""
    nics = _instance(ec2, instance_id)["NetworkInterfaces"]
    return {n["Attachment"]["DeviceIndex"]: n["Attachment"].get("EnaQueueCount") for n in nics}


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On m8gn.16xlarge one interface takes at most 64 ENA queues and network card 0 at most 256 in all;
    64 per interface and a 256 total are accepted, 128 on one interface and a 257th queue are refused.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    offered = None
    for itype in (_LAUNCH_TYPE, _TARGET_TYPE):
        zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
        offered = zones if offered is None else offered & zones
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert usable, f"no available zone offers both {_LAUNCH_TYPE} and {_TARGET_TYPE}: {sorted(offered)!r}"

    name = ctx.unique_name("sim2real-enaq-")
    vpc_id = ec2.create_vpc(CidrBlock="10.95.0.0/16",
                            TagSpecifications=[_tag_spec("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.95.1.0/24", AvailabilityZone=usable[0],
                                  TagSpecifications=[_tag_spec("subnet", name)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"{_AMI_PARAM} resolved to {ami!r}, not an AMI id"
    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_LAUNCH_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "DeleteOnTermination": True}],
        TagSpecifications=[_tag_spec("instance", name), _tag_spec("volume", name),
                           _tag_spec("network-interface", name)],
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))

    _until(lambda: _state(ec2, instance_id), lambda s: s == "running",
           "instance running", _budget(ctx, 600.0))
    ec2.stop_instances(InstanceIds=[instance_id])
    _until(lambda: _state(ec2, instance_id), lambda s: s == "stopped",
           "instance stopped", _budget(ctx, 600.0))

    # large-instance: the type is set only while the instance is stopped and it is never started.
    ec2.modify_instance_attribute(InstanceId=instance_id, InstanceType={"Value": _TARGET_TYPE})
    _until(lambda: _instance(ec2, instance_id)["InstanceType"], lambda t: t == _TARGET_TYPE,
           f"instance type {_TARGET_TYPE}", _budget(ctx, 120.0))

    primary = _instance(ec2, instance_id)["NetworkInterfaces"][0]
    attach0 = primary["Attachment"]["AttachmentId"]
    eni0 = primary["NetworkInterfaceId"]

    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni0, Attachment={"AttachmentId": attach0, "EnaQueueCount": _PER_INTERFACE_MAX})
    counts = _until(lambda: _queue_counts(ec2, instance_id), lambda c: c.get(0) == _PER_INTERFACE_MAX,
                    "queue count on the primary interface", _budget(ctx, 120.0))
    assert counts == {0: _PER_INTERFACE_MAX}, f"after setting {_PER_INTERFACE_MAX} queues, attachments read {counts!r}"

    over = _refusal(lambda: ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni0, Attachment={"AttachmentId": attach0, "EnaQueueCount": 2 * _PER_INTERFACE_MAX}))
    assert over == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value of "
        f"{_PER_INTERFACE_MAX}",
    ), f"per-interface refusal {over!r}"
    counts = _queue_counts(ec2, instance_id)
    assert counts == {0: _PER_INTERFACE_MAX}, f"a refused change still moved the queue count: {counts!r}"

    fillers = _CARD_POOL // _PER_INTERFACE_MAX - 1
    enis = []
    for _ in range(fillers + 1):
        eni = ec2.create_network_interface(
            SubnetId=subnet_id, Description=f"{name} secondary",
            TagSpecifications=[_tag_spec("network-interface", name)])["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(_teardown(lambda e=eni: _delete_eni(ec2, e), "InvalidNetworkInterfaceID.NotFound"))
        enis.append(eni)

    for device, eni in enumerate(enis[:fillers], start=1):
        ec2.attach_network_interface(NetworkInterfaceId=eni, InstanceId=instance_id, DeviceIndex=device,
                                     EnaQueueCount=_PER_INTERFACE_MAX)
    full = {d: _PER_INTERFACE_MAX for d in range(fillers + 1)}
    counts = _until(lambda: _queue_counts(ec2, instance_id), lambda c: c == full,
                    "every interface listed with its queue count", _budget(ctx, 180.0))
    assert sum(counts.values()) == _CARD_POOL, f"with the card at its {_CARD_POOL}-queue pool, attachments read {counts!r}"

    pool = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=enis[-1], InstanceId=instance_id, DeviceIndex=fillers + 1, EnaQueueCount=1))
    assert pool == (
        "InvalidParameterValue",
        f"The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum allowed "
        f"value of {_CARD_POOL}",
    ), f"pool refusal {pool!r}"
    spare = ec2.describe_network_interfaces(NetworkInterfaceIds=[enis[-1]])["NetworkInterfaces"][0]
    assert spare["Status"] == "available" and "Attachment" not in spare, (
        f"the refused interface is {spare['Status']!r} with attachment {spare.get('Attachment')!r}")
    counts = _queue_counts(ec2, instance_id)
    assert counts == full, f"a refused attach still changed the devices: {counts!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
