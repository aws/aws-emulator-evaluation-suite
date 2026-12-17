"""attach-beyond-the-ena-queue-pool-rejected-until-an-interface-detaches."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-beyond-the-ena-queue-pool-rejected-until-an-interface-detaches"
GROUP = "validation"
SERVICES = ['ec2']

INSTANCE_TYPE = "m8in.4xlarge"
PER_INTERFACE_MAX = 16
CARD_POOL = 64
AL2023_X86 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _labels(rtype: str, label: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "sim2real", "Value": label},
                                             {"Key": "Name", "Value": label}]}]


def _wait_for(read, done, what: str, budget_s: float = 300.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _instances_tagged(ec2, label: str) -> list[dict]:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "tag:sim2real", "Values": [label]}])
    return [i for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _terminate(ec2, instance_id: str):
    def undo() -> None:
        ec2.terminate_instances(InstanceIds=[instance_id])
        _wait_for(lambda: ec2.describe_instances(InstanceIds=[instance_id])
                  ["Reservations"][0]["Instances"][0]["State"]["Name"],
                  lambda s: s == "terminated", f"{instance_id} terminated", 600)
    return _teardown(undo, "InvalidInstanceID.NotFound")


def _drop_subnet(ec2, subnet_id: str):
    def undo() -> None:
        # Interfaces of a terminated instance release asynchronously; the subnet frees after them.
        _wait_for(lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
            lambda enis: not enis, f"subnet {subnet_id} free of interfaces", 300)
        ec2.delete_subnet(SubnetId=subnet_id)
    return _teardown(undo, "InvalidSubnetID.NotFound")


def _drop_interface(ec2, eni_id: str):
    def undo() -> None:
        # An interface attached to a terminating instance becomes deletable once it is available.
        _wait_for(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])
                  ["NetworkInterfaces"][0]["Status"], lambda s: s == "available",
                  f"{eni_id} available", 300)
        ec2.delete_network_interface(NetworkInterfaceId=eni_id)
    return _teardown(undo, "InvalidNetworkInterfaceID.NotFound")


def _attach_refusal(ctx, ec2, **attach) -> tuple[str, str]:
    """(code, message) of an AttachNetworkInterface expected refused; an attachment made is undone."""
    try:
        made = ec2.attach_network_interface(**attach)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_teardown(lambda a=made["AttachmentId"]: ec2.detach_network_interface(
        AttachmentId=a, Force=True), "InvalidAttachmentID.NotFound"))
    raise AssertionError(f"the attachment was expected to be refused but made {made['AttachmentId']!r}")


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """Once four interfaces at 16 ENA queues fill an m8in.4xlarge card's pool of 64, attaching a fifth
    with 1 queue is refused with InvalidParameterValue; after one interface detaches it attaches at 16.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html"""
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-enapool-")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE}; offered in {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.65.0.0/24",
                            TagSpecifications=_labels("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.65.0.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_labels("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_drop_subnet(ec2, subnet_id))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), f"CreateSubnet returned id {subnet_id!r}"

    spares = []
    for _ in range(CARD_POOL // PER_INTERFACE_MAX):
        eni_id = ec2.create_network_interface(
            SubnetId=subnet_id, Description=f"{label} spare",
            TagSpecifications=_labels("network-interface", label))["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(_drop_interface(ec2, eni_id))
        assert eni_id.startswith("eni-"), f"CreateNetworkInterface returned id {eni_id!r}"
        spares.append(eni_id)

    image_id = ctx.client("ssm").get_parameter(Name=AL2023_X86)["Parameter"]["Value"]
    instance_id = ec2.run_instances(
        ImageId=image_id, InstanceType=INSTANCE_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "DeleteOnTermination": True,
                            "EnaQueueCount": PER_INTERFACE_MAX}],
        TagSpecifications=_labels("instance", label) + _labels("network-interface", label),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_terminate(ec2, instance_id))
    assert instance_id.startswith("i-"), f"RunInstances returned instance id {instance_id!r}"

    def card(state: str):
        found = _instances_tagged(ec2, label)
        if len(found) != 1 or found[0]["State"]["Name"] != state:
            return None
        return sorted((n["NetworkInterfaceId"], n["Attachment"]["DeviceIndex"],
                       n["Attachment"].get("EnaQueueCount")) for n in found[0]["NetworkInterfaces"]
                      if n["Attachment"]["Status"] == "attached")

    primary = _wait_for(lambda: card("running"), lambda v: v is not None and len(v) == 1,
                        f"{instance_id} running with its primary interface")
    primary_id = primary[0][0]

    attachments = {}
    for device, eni_id in enumerate(spares[:-1], start=1):
        attachments[eni_id] = ec2.attach_network_interface(
            NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=device,
            EnaQueueCount=PER_INTERFACE_MAX)["AttachmentId"]
        assert re.fullmatch(r"eni-attach-[0-9a-f]+", attachments[eni_id]), (
            f"AttachNetworkInterface returned attachment id {attachments[eni_id]!r}")
    full = [(primary_id, 0, PER_INTERFACE_MAX)] + [
        (eni_id, d, PER_INTERFACE_MAX) for d, eni_id in enumerate(spares[:-1], start=1)]
    seen = _wait_for(lambda: card("running"), lambda v: v == sorted(full),
                     "four interfaces attached at 16 queues")
    assert sum(q for _, _, q in seen) == CARD_POOL, f"the card holds {seen!r}, not {CARD_POOL} queues"

    last = spares[-1]
    got = _attach_refusal(ctx, ec2, NetworkInterfaceId=last, InstanceId=instance_id,
                          DeviceIndex=len(spares), EnaQueueCount=1)
    assert got == ("InvalidParameterValue",
                   "The sum of ENA queue counts for all interfaces on network card 0 exceeds the "
                   f"maximum allowed value of {CARD_POOL}"), (
        f"attaching a fifth interface with 1 queue to a full card answered {got!r}")
    status = ec2.describe_network_interfaces(NetworkInterfaceIds=[last])["NetworkInterfaces"][0]
    assert (status["Status"], status.get("Attachment")) == ("available", None), (
        f"the refused interface reads status {status['Status']!r} with attachment "
        f"{status.get('Attachment')!r}")

    freed = spares[-2]
    ec2.detach_network_interface(AttachmentId=attachments[freed])
    _wait_for(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[freed])
              ["NetworkInterfaces"][0]["Status"], lambda s: s == "available", f"{freed} detached")
    ec2.attach_network_interface(NetworkInterfaceId=last, InstanceId=instance_id,
                                 DeviceIndex=len(spares), EnaQueueCount=PER_INTERFACE_MAX)
    after = sorted([r for r in full if r[0] != freed] + [(last, len(spares), PER_INTERFACE_MAX)])
    seen = _wait_for(lambda: card("running"), lambda v: v == after,
                     "the fifth interface attached at 16 queues in the freed room")
    assert sum(q for _, _, q in seen) == CARD_POOL, f"the card holds {seen!r}, not {CARD_POOL} queues"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
