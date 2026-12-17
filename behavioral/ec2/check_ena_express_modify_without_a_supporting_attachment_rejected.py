"""ena-express-modify-without-a-supporting-attachment-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-express-modify-without-a-supporting-attachment-rejected"
GROUP = "ena-express"
SERVICES = ["ec2"]

# A burstable type that does not offer ENA Express on its only network card.
_PLAIN_TYPE = "t3.micro"
_NET_CIDR = "10.73.0.0/16"
_SUBNET_CIDR = "10.73.1.0/24"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a normal return fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the modify was expected to be refused, but AWS answered {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, done, label: str, budget_s: float):
    """Read every 2 s until ``done(value)``; raise with the last value once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not observed in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _owned(kind: str, label: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _nic(ec2, eni_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]


def _run_state(ec2, instance_id: str) -> str:
    """State name of the instance; a just-launched id may not be listable yet."""
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-listed"
        raise
    return res[0]["Instances"][0]["State"]["Name"] if res else "not-listed"


def _stop_for_good(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _settle(lambda: _run_state(ec2, instance_id), lambda s: s == "terminated",
            f"{instance_id} terminated", budget_s)


def _remove_nic(ec2, eni_id: str, budget_s: float) -> None:
    _settle(lambda: _nic(ec2, eni_id)["Status"], lambda s: s == "available",
            f"{eni_id} released by its instance", budget_s)
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _al2023_x86(ec2) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-minimal-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "Amazon lists no available AL2023 minimal x86_64 image in this Region"
    return max(found, key=lambda i: i["CreationDate"])["ImageId"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ENA Express settings belong to an attachment: a modify on a detached interface is refused,
    and once attached to a type without ENA Express it is refused again while other attributes change.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-express.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1200.0 if left is None else left
    budget_s = max(60.0, min(360.0, left / 4))
    label = ctx.unique_name("sim2real-enaxm-")
    enable = {"EnaSrdEnabled": True}

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_PLAIN_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_PLAIN_TYPE}; offerings {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock=_NET_CIDR, TagSpecifications=_owned("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=_owned("subnet", label),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=f"{label} before",
        TagSpecifications=_owned("network-interface", label),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: _remove_nic(ec2, eni_id, budget_s), "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"interface id {eni_id!r} is not eni- shaped"

    detached = _refusal(lambda: ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id, EnaSrdSpecification=enable))
    assert detached == ("OperationNotPermitted", "Interface is not attached"), (
        f"ENA Express on a detached interface was refused as {detached!r}"
    )
    still_free = _nic(ec2, eni_id)
    assert still_free["Status"] == "available" and "Attachment" not in still_free, (
        f"the refused modify changed the interface: status {still_free['Status']!r}, "
        f"attachment {still_free.get('Attachment')!r}"
    )

    instance_id = ec2.run_instances(
        ImageId=_al2023_x86(ec2), InstanceType=_PLAIN_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_owned("instance", label) + _owned("volume", label),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _stop_for_good(ec2, instance_id, budget_s), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id {instance_id!r} is not i- shaped"
    _settle(lambda: _run_state(ec2, instance_id), lambda s: s == "running", f"{instance_id} running", budget_s)

    ec2.attach_network_interface(NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1)
    attachment = _settle(lambda: _nic(ec2, eni_id).get("Attachment", {}),
                         lambda a: a.get("Status") == "attached", f"{eni_id} attached", budget_s)
    assert attachment.get("InstanceId") == instance_id, "the interface is attached to another instance"
    card = attachment.get("NetworkCardIndex")
    assert card == 0, f"a {_PLAIN_TYPE} attachment reads network card {card!r}"

    unsupported = _refusal(lambda: ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id, EnaSrdSpecification=enable))
    assert unsupported == (
        "InvalidParameterValue",
        f"The attached instance type does not support ENA-SRD on network card {card}",
    ), f"ENA Express on a {_PLAIN_TYPE} attachment was refused as {unsupported!r}"

    # The same operation on the same attachment still changes an attribute the type supports.
    ec2.modify_network_interface_attribute(NetworkInterfaceId=eni_id, Description={"Value": f"{label} after"})
    changed = _settle(lambda: _nic(ec2, eni_id), lambda n: n.get("Description") == f"{label} after",
                      "the new description", budget_s)
    srd = changed.get("Attachment", {}).get("EnaSrdSpecification", {})
    assert srd.get("EnaSrdEnabled") is not True, f"the refused modify still enabled ENA Express: {srd!r}"
    assert changed["Attachment"].get("Status") == "attached", (
        f"the attachment is {changed['Attachment'].get('Status')!r} after the refusals"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
