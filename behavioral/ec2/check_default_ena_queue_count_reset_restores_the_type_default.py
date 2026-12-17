"""default-ena-queue-count-reset-restores-the-type-default."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-ena-queue-count-reset-restores-the-type-default"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8in.xlarge"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _marks(kinds, name: str):
    return [
        {"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}
        for k in kinds
    ]


def _zone(ec2) -> str:
    has_type = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    ready = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in has_type
    )
    assert ready, f"no available zone offers {_TYPE!r}; offerings were {sorted(has_type)!r}"
    return ready[0]


def _ami(ec2) -> str:
    pool = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert pool, "no Amazon Linux 2023 x86_64 image is published in this Region"
    return max(pool, key=lambda i: i["CreationDate"])["ImageId"]


def _describe(ec2, instance_id: str) -> dict | None:
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None
    hits = [i for r in res for i in r["Instances"]]
    return hits[0] if hits else None


def _reach(ec2, instance_id: str, want: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        inst = _describe(ec2, instance_id)
        if inst is not None and inst["State"]["Name"] == want:
            return inst
        if time.monotonic() > deadline:
            got = None if inst is None else inst["State"]["Name"]
            raise AssertionError(f"instance is {got!r} after {budget_s:.0f} s, waiting for {want!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _gone(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _reach(ec2, instance_id, "terminated", 420)


def _clear_subnet(ec2, subnet_id: str) -> None:
    deadline = time.monotonic() + 180
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError("interfaces still use the subnet after 180 s")
        time.sleep(2)
    ec2.delete_subnet(SubnetId=subnet_id)


def _device0(inst: dict) -> dict:
    hits = [
        e for e in inst.get("NetworkInterfaces", []) if e.get("Attachment", {}).get("DeviceIndex") == 0
    ]
    assert len(hits) == 1, f"expected one interface at device index 0, saw {len(hits)}"
    return hits[0]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An interface launched with a custom ENA queue count returns to the instance type's default
    when DefaultEnaQueueCount is set on its stopped instance's attachment: the custom count is
    dropped and neither the instance nor the interface view reports an EnaQueueCount.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enadef-")

    vpc = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=_marks(["vpc"], name))[
        "Vpc"
    ]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned an id shaped {vpc[:4]!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.74.16.0/24",
        AvailabilityZone=_zone(ec2),
        TagSpecifications=_marks(["subnet"], name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _clear_subnet(ec2, subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"CreateSubnet returned an id shaped {subnet[:7]!r}"
    )

    custom = 1
    instance_id = ec2.run_instances(
        ImageId=_ami(ec2),
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        NetworkInterfaces=[
            {"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": custom, "DeleteOnTermination": True}
        ],
        TagSpecifications=_marks(["instance", "volume", "network-interface"], name),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _gone(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned an instance id shaped {instance_id[:2]!r}"
    )
    first = _device0(_reach(ec2, instance_id, "running", 300))
    assert first["Attachment"].get("EnaQueueCount") == custom, (
        f"launched interface reports {first['Attachment'].get('EnaQueueCount')!r} queues, expected {custom}"
    )
    eni = first["NetworkInterfaceId"]
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni), f"primary interface id shaped {eni[:4]!r}"
    attachment_id = first["Attachment"]["AttachmentId"]
    assert re.fullmatch(r"eni-attach-[0-9a-f]{8,17}", attachment_id), (
        f"primary attachment id shaped {attachment_id[:11]!r}"
    )

    ec2.stop_instances(InstanceIds=[instance_id])
    stopped = _device0(_reach(ec2, instance_id, "stopped", 420))
    # A stop alone keeps the custom count, so only the reset below can clear it.
    assert stopped["Attachment"].get("EnaQueueCount") == custom, (
        f"the stopped instance's interface reports {stopped['Attachment'].get('EnaQueueCount')!r} "
        f"queues before the reset, expected {custom}"
    )
    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni,
        Attachment={"AttachmentId": attachment_id, "DefaultEnaQueueCount": True},
    )

    deadline = time.monotonic() + 120
    while True:
        att = _device0(_describe(ec2, instance_id))["Attachment"]
        if att.get("EnaQueueCount") != custom:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"interface still reports the custom count {custom} after the reset")
        time.sleep(2)
    # An attachment on the type default carries no EnaQueueCount at all.
    assert "EnaQueueCount" not in att, (
        f"after the reset the attachment still carries EnaQueueCount {att['EnaQueueCount']!r}"
    )
    assert att.get("Status") == "attached", f"the reset left the attachment {att.get('Status')!r}"
    via_eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    assert "EnaQueueCount" not in via_eni.get("Attachment", {}), (
        f"the interface view still carries EnaQueueCount {via_eni['Attachment']['EnaQueueCount']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
