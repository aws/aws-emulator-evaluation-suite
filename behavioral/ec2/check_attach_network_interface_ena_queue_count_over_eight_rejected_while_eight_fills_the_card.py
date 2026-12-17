"""attach-network-interface-ena-queue-count-over-eight-rejected-while-eight-fills-the-card."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-network-interface-ena-queue-count-over-eight-rejected-while-eight-fills-the-card"
GROUP = "ena-queue-limits"
SERVICES = ["ec2"]

#: Up to 8 ENA queues per interface and 32 per network card, across at most four interfaces.
_TYPE = "m8id.2xlarge"
_PER_NIC = 8
_POOL = 32
_LAUNCHED = 3


def _denied(fn, undo):
    """(code, message) of a refused call; a call that succeeds is undone through ``undo``, then fails."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    undo(reply)
    raise AssertionError(f"the attach was expected to be refused, yet it succeeded: {reply!r}")


def _limit(ctx, s):
    left = ctx.time_left()
    return s if left is None else max(5.0, min(s, left - 10.0))


def _until(ctx, read, ready, cap_s, what):
    """Read until ``ready`` holds for the value, failing with the last value past the deadline."""
    end = time.monotonic() + _limit(ctx, cap_s)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _describe_instance(ec2, iid):
    try:
        res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return next((i for r in res for i in r["Instances"]), None)


def _describe_eni(ec2, eni):
    try:
        return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidNetworkInterfaceID.NotFound":
            return None
        raise


def _drop_instance(ctx, ec2, iid):
    try:
        ec2.terminate_instances(InstanceIds=[iid])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _until(ctx, lambda: _describe_instance(ec2, iid),
           lambda r: r is None or r["State"]["Name"] == "terminated", 600.0, "termination")


def _drop_eni(ctx, ec2, eni):
    """Detach the interface if it is held, then delete it once it reads available."""
    rec = _describe_eni(ec2, eni)
    if rec is None:
        return
    held = rec.get("Attachment", {}).get("AttachmentId")
    if held and rec["Attachment"].get("Status") in ("attaching", "attached"):
        ec2.detach_network_interface(AttachmentId=held, Force=True)
    rec = _until(ctx, lambda: _describe_eni(ec2, eni),
                 lambda r: r is None or r["Status"] == "available", 300.0, "interface release")
    if rec is None:
        return
    try:
        ec2.delete_network_interface(NetworkInterfaceId=eni)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidNetworkInterfaceID.NotFound":
            raise


def _al2023(ec2):
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert imgs, "no Amazon Linux 2023 x86_64 image owned by Amazon is available"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet(ec2, net):
    at = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in at]
    assert zones, f"none of the network's zones offers {_TYPE}; offerings: {sorted(at)!r}"
    return [net.subnets[z] for z in zones]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Attaching an interface with more ENA queues than the type allows per interface is refused
    and leaves it unattached, while the per-interface maximum attaches and fills the card's pool.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = _subnet(ec2, net)
    image = _al2023(ec2)
    label = [{"Key": "sim2real", "Value": ctx.unique_name("sim2real-enaqatt-")}]

    launched = subnet = None
    for subnet in subnets:
        # Each zone has its own capacity; one that has none for the type is skipped for the next.
        try:
            launched = ec2.run_instances(
                ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                NetworkInterfaces=[
                    {"DeviceIndex": d, "SubnetId": subnet, "Groups": [net.security_group_id],
                     "EnaQueueCount": _PER_NIC}
                    for d in range(_LAUNCHED)
                ],
                TagSpecifications=[{"ResourceType": t, "Tags": label}
                                   for t in ("instance", "network-interface", "volume")],
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
    assert launched is not None, f"no zone offering {_TYPE} had capacity for the launch"
    iid = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda iid=iid: _drop_instance(ctx, ec2, iid))
    assert iid.startswith("i-"), f"RunInstances returned id {iid!r}"

    eni = ec2.create_network_interface(
        SubnetId=subnet, Groups=[net.security_group_id], Description="sim2real ena queue attach",
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": label}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda eni=eni: _drop_eni(ctx, ec2, eni))
    assert eni.startswith("eni-"), f"CreateNetworkInterface returned id {eni!r}"
    _until(ctx, lambda: _describe_instance(ec2, iid),
           lambda r: r is not None and r["State"]["Name"] == "running", 600.0, "instance running")

    def undo(reply):
        ctx.on_cleanup(lambda a=reply["AttachmentId"]: ec2.detach_network_interface(
            AttachmentId=a, Force=True))

    # The next power of two above the maximum, so only the per-interface ceiling can refuse it.
    over = _denied(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=iid, DeviceIndex=_LAUNCHED,
        EnaQueueCount=_PER_NIC * 2), undo)
    assert over == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value of {_PER_NIC}",
    ), f"attaching with {_PER_NIC * 2} queues answered {over!r}"
    after = _describe_eni(ec2, eni)
    assert after["Status"] == "available" and "Attachment" not in after, (
        f"the refused attach left the interface {after['Status']!r} with {after.get('Attachment')!r}"
    )

    attach_id = ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=iid, DeviceIndex=_LAUNCHED, EnaQueueCount=_PER_NIC,
    )["AttachmentId"]
    assert attach_id.startswith("eni-attach-"), f"AttachNetworkInterface returned {attach_id!r}"

    held = _until(ctx, lambda: _describe_eni(ec2, eni),
                  lambda r: r.get("Attachment", {}).get("Status") == "attached", 300.0,
                  "the attachment")
    assert held["Attachment"].get("EnaQueueCount") == _PER_NIC, (
        f"the attached interface lists {held['Attachment'].get('EnaQueueCount')!r} queues"
    )
    inst = _describe_instance(ec2, iid)
    total = sum(n["Attachment"].get("EnaQueueCount", 0) for n in inst["NetworkInterfaces"])
    assert len(inst["NetworkInterfaces"]) == _LAUNCHED + 1 and total == _POOL, (
        f"the instance lists {len(inst['NetworkInterfaces'])} interfaces with {total} queues, "
        f"expected {_LAUNCHED + 1} holding the card's {_POOL}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
