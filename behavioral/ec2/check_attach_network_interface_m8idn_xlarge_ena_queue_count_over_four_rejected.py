"""attach-network-interface-m8idn-xlarge-ena-queue-count-over-four-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-network-interface-m8idn-xlarge-ena-queue-count-over-four-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8idn.xlarge"
_PER_INTERFACE_MAX = 4
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``, pausing 2 s between reads; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the instance and wait for it to reach terminated, so its subnet can go."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(
        lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0][
            "State"
        ]["Name"],
        lambda s: s == "terminated",
        budget_s=300,
        what=f"instance {instance_id} terminated",
    )


def _delete_interface(ec2, eni_id: str) -> None:
    """Delete the interface once the terminated instance has released it."""
    _until(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][
            0
        ]["Status"],
        lambda s: s == "available",
        budget_s=300,
        what=f"interface {eni_id} available",
    )
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out an interface the terminated instance still releases."""
    for attempt in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(min(2 * 2**attempt, 20))


def _zone_offering(ec2, instance_type: str) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {instance_type}; offerings were {sorted(offered)!r}"
    return usable[0]


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c5",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Attaching an interface to a running m8idn.xlarge takes at most 4 ENA queues: 5 (no power of 2)
    and 8 (over the maximum) are refused and leave it available; 4 attaches and reads back.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enaq-m8idn-")

    card = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"][
        "NetworkCards"
    ][0]
    assert card.get("MaximumEnaQueueCountPerInterface") == _PER_INTERFACE_MAX, (
        f"{_TYPE} card 0 reports MaximumEnaQueueCountPerInterface "
        f"{card.get('MaximumEnaQueueCountPerInterface')!r}, expected {_PER_INTERFACE_MAX}"
    )

    tag_list = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.95.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")
    )
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.95.1.0/24",
        AvailabilityZone=_zone_offering(ec2, _TYPE),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda s=subnet_id: _delete_subnet(ec2, s), "InvalidSubnetID.NotFound")
    )
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id,
        Description=marker,
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": tag_list}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(
        _teardown(
            lambda n=eni_id: _delete_interface(ec2, n), "InvalidNetworkInterfaceID.NotFound"
        )
    )
    assert eni_id.startswith("eni-"), f"CreateNetworkInterface returned an id of {len(eni_id)} chars"

    instance_id = ec2.run_instances(
        ImageId=_IMAGE,
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet_id,
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": tag_list},
            {"ResourceType": "volume", "Tags": tag_list},
            {"ResourceType": "network-interface", "Tags": tag_list},
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda i=instance_id: _terminate(ec2, i), "InvalidInstanceID.NotFound")
    )
    assert instance_id.startswith("i-"), f"RunInstances returned an id of {len(instance_id)} chars"

    def read_instance() -> dict:
        # A new instance id may answer not-found to DescribeInstances until it propagates.
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            return {}
        return found[0]["Instances"][0] if found else {}

    _until(
        read_instance,
        lambda i: i.get("State", {}).get("Name") == "running",
        budget_s=420,
        what=f"{_TYPE} instance running",
    )

    def attach(queues: int) -> dict:
        return ec2.attach_network_interface(
            NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=queues
        )

    # On attach, a count that is not a power of two is refused before the maximum is compared.
    over = _PER_INTERFACE_MAX + 1
    got = _refusal(lambda: attach(over))
    assert got == ("InvalidParameterValue", "The ENA queue count specified must be a power of 2"), (
        f"attaching with {over} ENA queues to {_TYPE} answered {got!r}"
    )
    next_power = _PER_INTERFACE_MAX * 2
    got = _refusal(lambda: attach(next_power))
    assert got == (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    ), f"attaching with {next_power} ENA queues to {_TYPE} answered {got!r}"

    def read_eni() -> dict:
        return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]

    refused_view = read_eni()
    assert refused_view["Status"] == "available" and "Attachment" not in refused_view, (
        f"after the refused attach the interface is {refused_view['Status']!r} with attachment "
        f"{refused_view.get('Attachment')!r}"
    )

    attachment_id = attach(_PER_INTERFACE_MAX)["AttachmentId"]
    assert attachment_id.startswith("eni-attach-"), (
        f"AttachNetworkInterface returned an attachment id of {len(attachment_id)} chars"
    )
    view = _until(
        read_eni,
        lambda n: n.get("Attachment", {}).get("Status") == "attached",
        budget_s=180,
        what=f"interface attached with {_PER_INTERFACE_MAX} ENA queues",
    )
    att = view["Attachment"]
    assert (att["AttachmentId"], att["InstanceId"], att["DeviceIndex"]) == (
        attachment_id,
        instance_id,
        1,
    ), "the attachment does not name the returned attachment, the instance and device index 1"
    assert att.get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the attached interface reads back EnaQueueCount {att.get('EnaQueueCount')!r}, "
        f"expected {_PER_INTERFACE_MAX}"
    )

    secondary = _until(
        lambda: [
            n
            for n in read_instance().get("NetworkInterfaces", [])
            if n["NetworkInterfaceId"] == eni_id
        ],
        lambda found: len(found) == 1,
        budget_s=120,
        what="the instance listing the attached interface",
    )
    assert secondary[0]["Attachment"].get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        "DescribeInstances shows the attached interface with EnaQueueCount "
        f"{secondary[0]['Attachment'].get('EnaQueueCount')!r}, expected {_PER_INTERFACE_MAX}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
