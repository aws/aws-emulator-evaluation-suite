"""m8i-flex-xlarge-ena-queue-modify-above-two-rejected-on-stopped-instance."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8i-flex-xlarge-ena-queue-modify-above-two-rejected-on-stopped-instance"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8i-flex.xlarge"
# Documented maximum ENA queues per interface for m8i-flex.xlarge.
_MAX = 2
_OVER_MSG = f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value of {_MAX}"
_NOT_POWER_MSG = "The ENA queue count specified must be a power of 2"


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


def _wait_for(read, done, what: str, budget_s: float = 600.0):
    """Read until ``done(value)``; raises naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _describe(ec2, instance_id: str) -> dict:
    """The instance, or an empty dict while a fresh id is not yet readable."""
    try:
        return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return {}
        raise


def _state(ec2, instance_id: str):
    return _describe(ec2, instance_id).get("State", {}).get("Name")


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_for(lambda: _state(ec2, instance_id), lambda s: s == "terminated", "instance terminated")


def _primary_queue_count(ec2, instance_id: str):
    nics = _describe(ec2, instance_id)["NetworkInterfaces"]
    primary = [n for n in nics if n["Attachment"]["DeviceIndex"] == 0]
    assert len(primary) == 1, f"expected one primary interface, got {len(primary)}"
    return primary[0]["Attachment"].get("EnaQueueCount")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On a stopped m8i-flex.xlarge, an interface's ENA queues set to 3 is refused as not a power
    of 2 and to 4 as over the maximum, leaving the count unchanged; the maximum of 2 is applied.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-enamod-")
    tag_list = [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert vpc.startswith("vpc-"), f"vpc id has shape {vpc[:4]!r}, expected vpc-"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.73.4.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert subnet.startswith("subnet-"), f"subnet id has shape {subnet[:7]!r}, expected subnet-"

    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is available in this region"
    image_id = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    launched = ec2.run_instances(
        ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet, "EnaQueueCount": 1}],
        TagSpecifications=[{"ResourceType": "instance", "Tags": tag_list},
                           {"ResourceType": "volume", "Tags": tag_list}])
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert instance_id.startswith("i-"), f"instance id has shape {instance_id[:2]!r}, expected i-"

    _wait_for(lambda: _state(ec2, instance_id), lambda s: s == "running", "instance running")
    assert _primary_queue_count(ec2, instance_id) == 1, "the launch did not keep the requested 1 ENA queue"
    ec2.stop_instances(InstanceIds=[instance_id])
    stopped = _wait_for(lambda: _describe(ec2, instance_id),
                        lambda i: i.get("State", {}).get("Name") == "stopped", "instance stopped")
    eni = [n for n in stopped["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0][0]
    eni_id, attachment_id = eni["NetworkInterfaceId"], eni["Attachment"]["AttachmentId"]
    assert eni_id.startswith("eni-"), f"network interface id has shape {eni_id[:4]!r}, expected eni-"
    assert attachment_id.startswith("eni-attach-"), f"attachment id has shape {attachment_id[:11]!r}"

    def modify(count: int):
        return ec2.modify_network_interface_attribute(
            NetworkInterfaceId=eni_id, Attachment={"AttachmentId": attachment_id, "EnaQueueCount": count})

    odd = _refused(lambda: modify(_MAX + 1))
    assert odd == ("InvalidParameterValue", _NOT_POWER_MSG), f"modify to {_MAX + 1} ENA queues gave {odd!r}"
    doubled = _refused(lambda: modify(_MAX * 2))
    assert doubled == ("InvalidParameterValue", _OVER_MSG), f"modify to {_MAX * 2} ENA queues gave {doubled!r}"
    after_refusal = _primary_queue_count(ec2, instance_id)
    assert after_refusal == 1, f"the refused modifies changed EnaQueueCount to {after_refusal!r}"

    modify(_MAX)
    applied = _wait_for(lambda: _primary_queue_count(ec2, instance_id), lambda c: c == _MAX,
                        f"EnaQueueCount {_MAX} on the primary interface", 120.0)
    assert applied == _MAX, f"EnaQueueCount reads {applied!r} after the accepted modify"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
