"""attach-network-interface-ena-queue-count-not-a-power-of-two-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-network-interface-ena-queue-count-not-a-power-of-two-rejected"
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


def _labels(kinds, name: str):
    return [
        {"ResourceType": k, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}
        for k in kinds
    ]


def _zone_for_type(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    return zones[0]


def _al2023_image(ec2) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert found, "no Amazon Linux 2023 x86_64 image is published in this Region"
    return max(found, key=lambda i: i["CreationDate"])["ImageId"]


def _state(ec2, instance_id: str) -> str | None:
    try:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None
    names = [i["State"]["Name"] for r in res for i in r["Instances"]]
    return names[0] if names else None


def _until_state(ec2, instance_id: str, want: str, budget_s: float) -> None:
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = _state(ec2, instance_id)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance is {seen!r} after {budget_s:.0f} s, waiting for {want!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _end_instance(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until_state(ec2, instance_id, "terminated", 420)


def _drop_interface(ec2, eni: str) -> None:
    """Delete the interface once its attachment, if any, has been released."""
    deadline = time.monotonic() + 180
    while True:
        try:
            cur = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidNetworkInterfaceID.NotFound":
                return
            raise
        if not cur or cur[0]["Status"] == "available":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"interface still {cur[0]['Status']!r} after 180 s")
        time.sleep(2)
    ec2.delete_network_interface(NetworkInterfaceId=eni)


def _subnet_drained_then_deleted(ec2, subnet_id: str) -> None:
    deadline = time.monotonic() + 180
    while ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]:
        if time.monotonic() > deadline:
            raise AssertionError("interfaces still occupy the subnet after 180 s")
        time.sleep(2)
    ec2.delete_subnet(SubnetId=subnet_id)


def _attachment(ec2, eni: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Attaching an interface with an ENA queue count that is not a power of two is refused with
    InvalidParameterValue and leaves the interface available; the same attach with 2 queues
    succeeds and the attachment reports 2, where an attachment on the type default reports none.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enapow-")

    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=_labels(["vpc"], name))[
        "Vpc"
    ]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned an id shaped {vpc[:4]!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock="10.72.4.0/24",
        AvailabilityZone=_zone_for_type(ec2),
        TagSpecifications=_labels(["subnet"], name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: _subnet_drained_then_deleted(ec2, subnet), "InvalidSubnetID.NotFound")
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"CreateSubnet returned an id shaped {subnet[:7]!r}"
    )

    eni = ec2.create_network_interface(
        SubnetId=subnet,
        Description=f"{name} secondary",
        TagSpecifications=_labels(["network-interface"], name),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(
        _teardown(lambda: _drop_interface(ec2, eni), "InvalidNetworkInterfaceID.NotFound")
    )
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni), (
        f"CreateNetworkInterface returned an id shaped {eni[:4]!r}"
    )

    launched = ec2.run_instances(
        ImageId=_al2023_image(ec2),
        InstanceType=_TYPE,
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
        TagSpecifications=_labels(["instance", "volume", "network-interface"], name),
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _end_instance(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned an instance id shaped {instance_id[:2]!r}"
    )
    _until_state(ec2, instance_id, "running", 300)
    # The primary interface, launched without a count, sits on the type default: no EnaQueueCount.
    primary = ec2.describe_network_interfaces(
        Filters=[
            {"Name": "attachment.instance-id", "Values": [instance_id]},
            {"Name": "attachment.device-index", "Values": ["0"]},
        ]
    )["NetworkInterfaces"]
    assert len(primary) == 1, f"expected one primary interface, saw {len(primary)}"
    assert "EnaQueueCount" not in primary[0]["Attachment"], (
        f"the default primary attachment reports EnaQueueCount "
        f"{primary[0]['Attachment']['EnaQueueCount']!r}"
    )

    odd = 3
    try:
        resp = ec2.attach_network_interface(
            NetworkInterfaceId=eni, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=odd
        )
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        raise AssertionError(f"attach with EnaQueueCount={odd} was accepted: {resp!r}")
    assert err["Code"] == "InvalidParameterValue", f"odd queue count attach gave {err!r}"
    assert err["Message"] == "The ENA queue count specified must be a power of 2", f"odd queue count attach message was {err['Message']!r}"
    after_refusal = _attachment(ec2, eni)
    assert after_refusal["Status"] == "available" and "Attachment" not in after_refusal, (
        f"the refused attach changed the interface: status {after_refusal['Status']!r}, "
        f"attachment {after_refusal.get('Attachment')!r}"
    )

    good = 2
    attach_id = ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=good
    )["AttachmentId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.detach_network_interface(AttachmentId=attach_id, Force=True),
            "InvalidAttachmentID.NotFound",
        )
    )
    assert re.fullmatch(r"eni-attach-[0-9a-f]{8,17}", attach_id), (
        f"AttachNetworkInterface returned an attachment id shaped {attach_id[:11]!r}"
    )
    deadline = time.monotonic() + 120
    while True:
        view = _attachment(ec2, eni)
        att = view.get("Attachment", {})
        if att.get("Status") == "attached":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"interface attachment never settled: {att!r}")
        time.sleep(2)
    assert att.get("InstanceId") == instance_id, "the interface is attached to another instance"
    assert att.get("EnaQueueCount") == good, (
        f"the attached interface reports EnaQueueCount {att.get('EnaQueueCount')!r}, expected {good}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
