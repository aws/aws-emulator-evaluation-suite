"""ena-express-attach-leaves-udp-off-unless-requested."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-express-attach-leaves-udp-off-unless-requested"
GROUP = "ena-express"
SERVICES = ["ec2"]

# The smallest ENA Express capable type; the feature is offered only on 4xlarge and above.
_SRD_TYPE = "c6gn.4xlarge"  # large-instance: ENA Express needs a type that supports SRD
_VPC_CIDR = "10.71.0.0/16"
_SUBNET_CIDR = "10.71.4.0/24"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, label: str, budget_s: float):
    """Re-read every 2 s until ``done(value)``; raise with the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} not reached in {budget_s:.0f}s; last value {value!r}")
        time.sleep(2)


def _labelled(kind: str, run_name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": run_name}]}]


def _eni(ec2, eni_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]


def _srd(ec2, eni_id: str) -> dict | None:
    """The attachment's EnaSrdSpecification as DescribeNetworkInterfaces reports it."""
    return _eni(ec2, eni_id).get("Attachment", {}).get("EnaSrdSpecification")


def _instance_state(ec2, instance_id: str) -> str:
    """The instance's state name; one RunInstances has just minted may not be readable yet."""
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return "not-visible-yet"
        raise
    return found[0]["Instances"][0]["State"]["Name"] if found else "not-visible-yet"


def _end_instance(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(lambda: _instance_state(ec2, instance_id), lambda s: s == "terminated",
              f"instance {instance_id} terminated", budget_s)


def _drop_eni(ec2, eni_id: str, budget_s: float) -> None:
    """Delete the interface once its instance has released it."""
    _wait_for(lambda: _eni(ec2, eni_id)["Status"], lambda s: s == "available",
              f"interface {eni_id} released", budget_s)
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _arm64_image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-minimal-*-arm64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "Amazon publishes no available AL2023 minimal arm64 image in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Attaching with ENA Express on and no UDP setting leaves ENA Express UDP off, while asking for
    both turns both on; a later modify turns UDP on for the attachment it names and leaves another
    attachment's UDP off.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-express-configure.html
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    wait_s = max(60.0, min(420.0, left / 4))
    name = ctx.unique_name("sim2real-enax-")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SRD_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_SRD_TYPE}; offerings {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_labelled("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=_labelled("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    # Interfaces are made before the instance so their deletes run after it terminates.
    tcp_only = ec2.create_network_interface(
        SubnetId=subnet_id, Description=f"{name} tcp", TagSpecifications=_labelled("network-interface", name),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=tcp_only: _drop_eni(ec2, e, wait_s), "InvalidNetworkInterfaceID.NotFound"))
    both = ec2.create_network_interface(
        SubnetId=subnet_id, Description=f"{name} udp", TagSpecifications=_labelled("network-interface", name),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=both: _drop_eni(ec2, e, wait_s), "InvalidNetworkInterfaceID.NotFound"))
    untouched = ec2.create_network_interface(
        SubnetId=subnet_id, Description=f"{name} kept", TagSpecifications=_labelled("network-interface", name),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=untouched: _drop_eni(ec2, e, wait_s), "InvalidNetworkInterfaceID.NotFound"))
    for eni_id in (tcp_only, both, untouched):
        assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"interface id {eni_id!r} is not eni- shaped"

    instance_id = ec2.run_instances(
        ImageId=_arm64_image(ec2), InstanceType=_SRD_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_labelled("instance", name) + _labelled("volume", name),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _end_instance(ec2, instance_id, wait_s), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), f"instance id {instance_id!r} is not i- shaped"
    _wait_for(lambda: _instance_state(ec2, instance_id), lambda s: s == "running",
              f"instance {instance_id} running", wait_s)

    ec2.attach_network_interface(
        NetworkInterfaceId=tcp_only, InstanceId=instance_id, DeviceIndex=1,
        EnaSrdSpecification={"EnaSrdEnabled": True},
    )
    tcp_spec = _wait_for(lambda: _srd(ec2, tcp_only), lambda s: s is not None,
                         "ENA Express settings on the first attachment", wait_s)
    assert tcp_spec.get("EnaSrdEnabled") is True, f"ENA Express on the first attachment reads {tcp_spec!r}"
    assert tcp_spec.get("EnaSrdUdpSpecification", {}).get("EnaSrdUdpEnabled") is False, (
        f"UDP was not requested yet the first attachment reads {tcp_spec!r}"
    )

    ec2.attach_network_interface(
        NetworkInterfaceId=both, InstanceId=instance_id, DeviceIndex=2,
        EnaSrdSpecification={"EnaSrdEnabled": True, "EnaSrdUdpSpecification": {"EnaSrdUdpEnabled": True}},
    )
    udp_spec = _wait_for(lambda: _srd(ec2, both), lambda s: s is not None,
                         "ENA Express settings on the second attachment", wait_s)
    assert udp_spec.get("EnaSrdEnabled") is True, f"ENA Express on the second attachment reads {udp_spec!r}"
    assert udp_spec.get("EnaSrdUdpSpecification", {}).get("EnaSrdUdpEnabled") is True, (
        f"UDP was requested with ENA Express yet the second attachment reads {udp_spec!r}"
    )

    # A third attachment made like the first stays out of the modify below.
    ec2.attach_network_interface(
        NetworkInterfaceId=untouched, InstanceId=instance_id, DeviceIndex=3,
        EnaSrdSpecification={"EnaSrdEnabled": True},
    )
    kept_spec = _wait_for(lambda: _srd(ec2, untouched), lambda s: s is not None,
                          "ENA Express settings on the third attachment", wait_s)
    assert kept_spec.get("EnaSrdUdpSpecification", {}).get("EnaSrdUdpEnabled") is False, (
        f"UDP was not requested yet the third attachment reads {kept_spec!r}"
    )

    # UDP can be turned on later for an attachment made without it.
    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=tcp_only,
        EnaSrdSpecification={"EnaSrdEnabled": True, "EnaSrdUdpSpecification": {"EnaSrdUdpEnabled": True}},
    )
    raised = _wait_for(
        lambda: _srd(ec2, tcp_only),
        lambda s: bool(s) and s.get("EnaSrdUdpSpecification", {}).get("EnaSrdUdpEnabled") is True,
        "UDP on for the first attachment after the modify", wait_s,
    )
    assert raised.get("EnaSrdEnabled") is True, f"the modify left the first attachment as {raised!r}"
    after = _srd(ec2, untouched)
    assert after == {"EnaSrdEnabled": True, "EnaSrdUdpSpecification": {"EnaSrdUdpEnabled": False}}, (
        f"a modify naming another interface changed the third attachment to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
