"""m8a-medium-ena-queue-count-above-one-per-interface-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8a-medium-ena-queue-count-above-one-per-interface-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8a.medium"
# Documented maximum ENA queues per interface for m8a.medium.
_MAX_PER_INTERFACE = 1
_OVER = f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value of {_MAX_PER_INTERFACE}"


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


def _poll(read, done, what: str, budget_s: float = 300.0):
    """Read until ``done(value)``; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _instance(ec2, instance_id: str) -> dict:
    """The instance, or an empty dict while a new id is not yet visible to reads."""
    try:
        return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return {}
        raise


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _poll(lambda: _instance(ec2, instance_id).get("State", {}).get("Name"), lambda s: s == "terminated",
          f"termination of {_TYPE} instance", 600.0)


def _delete_eni(ec2, eni_id: str) -> None:
    _poll(lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]["Status"],
          lambda s: s == "available", "a detached network interface", 300.0)
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _refusal(fn, on_success) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success is handed to ``on_success`` and fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success(result)
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An m8a.medium interface takes at most one ENA queue: one is launched and attached with it,
    two is refused at launch and at attach, and the refused calls leave no instance or attachment.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    run_tag = ctx.unique_name("sim2real-enaq-")
    tags_ = [{"Key": "sim2real", "Value": run_tag}, {"Key": "Name", "Value": run_tag}]

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": tags_}]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"vpc id has shape {vpc_id[:4]!r}, expected vpc-"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.8.0/24", AvailabilityZone=usable[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id has shape {subnet_id[:7]!r}, expected subnet-"
    eni_id = ec2.create_network_interface(SubnetId=subnet_id, Description=run_tag,
                                          TagSpecifications=spec("network-interface"))["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: _delete_eni(ec2, eni_id), "InvalidNetworkInterfaceID.NotFound"))
    assert eni_id.startswith("eni-"), f"network interface id has shape {eni_id[:4]!r}, expected eni-"

    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is available in this region"
    ami = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    def launch(count: int) -> dict:
        return ec2.run_instances(
            ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": count}],
            TagSpecifications=spec("instance") + spec("volume"))

    def stray(result: dict) -> None:
        for inst in result.get("Instances", []):
            ctx.on_cleanup(_teardown(lambda i=inst["InstanceId"]: _terminate(ec2, i),
                                     "InvalidInstanceID.NotFound"))

    over = _refusal(lambda: launch(_MAX_PER_INTERFACE + 1), stray)
    assert over == ("InvalidParameterValue", _OVER), f"launch with 2 ENA queues gave {over!r}"
    leftover = [i["InstanceId"] for r in ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real", "Values": [run_tag]}])["Reservations"] for i in r["Instances"]]
    assert leftover == [], f"the refused launch left {len(leftover)} instance(s) behind"

    instance_id = launch(_MAX_PER_INTERFACE)["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert instance_id.startswith("i-"), f"instance id has shape {instance_id[:2]!r}, expected i-"
    running = _poll(lambda: _instance(ec2, instance_id), lambda i: i.get("State", {}).get("Name") == "running",
                    f"{_TYPE} running", 600.0)
    primary = [n for n in running["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0]
    assert len(primary) == 1, f"expected one primary interface, got {len(primary)}"
    assert primary[0]["Attachment"].get("EnaQueueCount") == _MAX_PER_INTERFACE, (
        f"primary interface reports EnaQueueCount {primary[0]['Attachment'].get('EnaQueueCount')!r}, "
        f"expected {_MAX_PER_INTERFACE}")

    attach_over = _refusal(
        lambda: ec2.attach_network_interface(NetworkInterfaceId=eni_id, InstanceId=instance_id,
                                             DeviceIndex=1, EnaQueueCount=_MAX_PER_INTERFACE + 1),
        lambda r: None)
    assert attach_over == ("InvalidParameterValue", _OVER), f"attach with 2 ENA queues gave {attach_over!r}"
    unattached = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    assert unattached["Status"] == "available" and "Attachment" not in unattached, (
        f"the refused attach left the interface {unattached['Status']!r} with attachment "
        f"{unattached.get('Attachment')!r}")

    attachment_id = ec2.attach_network_interface(NetworkInterfaceId=eni_id, InstanceId=instance_id,
                                                 DeviceIndex=1, EnaQueueCount=_MAX_PER_INTERFACE)["AttachmentId"]
    assert attachment_id.startswith("eni-attach-"), f"attachment id has shape {attachment_id[:11]!r}"
    attached = _poll(
        lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0],
        lambda n: n.get("Attachment", {}).get("Status") == "attached", "the second interface attached")
    assert attached["Attachment"]["InstanceId"] == instance_id, "the interface attached to another instance"
    assert attached["Attachment"].get("EnaQueueCount") == _MAX_PER_INTERFACE, (
        f"attached interface reports EnaQueueCount {attached['Attachment'].get('EnaQueueCount')!r}, "
        f"expected {_MAX_PER_INTERFACE}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
