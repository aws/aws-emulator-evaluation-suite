"""ena-queues-m8idn-large-modify-above-2-on-stopped-instance-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queues-m8idn-large-modify-above-2-on-stopped-instance-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_KIND = "m8idn.large"
_CAP = 2
_X86_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _err(fn) -> tuple[str, str]:
    """Return the refusal ``fn`` meets as (code, message); an accepted call fails the check."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"AWS accepted a call that should be refused: {reply!r}")


def _safe(fn, *not_found: str):
    """A cleanup that swallows only ``not_found`` codes and raises every other failure."""

    def _do() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _do


def _end_instance(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _queues_on(ec2, eni: str, want: int, budget_s: float = 120.0) -> int:
    """Poll DescribeNetworkInterfaces until the attachment's ENA queue count reads ``want``."""
    limit = time.monotonic() + budget_s
    while True:
        att = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0][
            "Attachment"
        ]
        have = att.get("EnaQueueCount")
        if have == want:
            return have
        if time.monotonic() > limit:
            raise AssertionError(f"attachment ENA queue count reads {have!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On a stopped m8idn.large, raising an attached interface's ENA queue count to 4 is refused at the
    per-interface maximum of 2 and leaves the count unchanged; the identical change to 2 is applied.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enaidn-")
    labels = [{"Key": "sim2real", "Value": name}]

    vpc = ec2.create_vpc(
        CidrBlock="10.208.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_safe(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    offers = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_KIND]}],
        )["InstanceTypeOfferings"]
    }
    up = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offers
    )
    assert up, f"no available zone offers {_KIND}; offerings {sorted(offers)!r}"

    ami = ctx.client("ssm").get_parameter(Name=_X86_AMI)["Parameter"]["Value"]
    # Zone capacity for a size comes and goes; the next offered zone is tried on that code only.
    inst = None
    for slot, zone in enumerate(up):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.208.{4 + slot}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _safe(lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        try:
            inst = ec2.run_instances(
                ImageId=ami, InstanceType=_KIND, MinCount=1, MaxCount=1,
                NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": 1,
                                    "DeleteOnTermination": True}],
                TagSpecifications=[
                    {"ResourceType": t, "Tags": labels}
                    for t in ("instance", "volume", "network-interface")
                ],
            )["Instances"][0]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            continue
        break
    assert inst, f"no capacity for {_KIND} in any of {up!r}"
    iid = inst["InstanceId"]
    ctx.on_cleanup(_safe(lambda i=iid: _end_instance(ec2, i), "InvalidInstanceID.NotFound"))
    eni = inst["NetworkInterfaces"][0]["NetworkInterfaceId"]
    attachment = inst["NetworkInterfaces"][0]["Attachment"]["AttachmentId"]

    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    # An attached interface's queue count changes only while the instance is stopped.
    ec2.stop_instances(InstanceIds=[iid])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    _queues_on(ec2, eni, 1)

    def set_queues(n: int):
        return ec2.modify_network_interface_attribute(
            NetworkInterfaceId=eni, Attachment={"AttachmentId": attachment, "EnaQueueCount": n}
        )

    # Modify checks the power-of-2 rule first, so the next count over the cap is 4.
    code, msg = _err(lambda: set_queues(_CAP * 2))
    assert code == "InvalidParameterValue", f"setting 4 queues was refused with {code!r}"
    assert msg == (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_CAP}"
    ), f"setting 4 queues was refused with message {msg!r}"
    _queues_on(ec2, eni, 1)

    set_queues(_CAP)
    _queues_on(ec2, eni, _CAP)
    # The instance view converges on the interface's new count.
    until = time.monotonic() + 120
    while True:
        shown = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
        via_instance = [n["Attachment"].get("EnaQueueCount") for n in shown["NetworkInterfaces"]]
        if via_instance == [_CAP] or time.monotonic() > until:
            break
        time.sleep(2)
    assert via_instance == [_CAP], f"DescribeInstances shows queue counts {via_instance!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
