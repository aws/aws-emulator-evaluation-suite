"""ena-queue-count-over-interface-maximum-on-attach-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-over-interface-maximum-on-attach-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8gn.large"
_PER_INTERFACE_MAX = 2
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tags(kind, marker):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": marker}]}]


def _until(read, done, what, budget_s=300.0):
    """Poll ``read()`` until ``done`` holds for its value; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last value {value!r}")
        time.sleep(2)


def _delete_retrying(undo, gone, busy=("DependencyViolation", "InvalidNetworkInterface.InUse")):
    """Run a delete; a not-found code means done, a busy code backs off for at most 10 tries."""
    delay = 2.0
    for attempt in range(10):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _instance(ec2, instance_id):
    resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    return resv[0]["Instances"][0]


def _terminate(ec2, instance_id):
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )


def _zone(ec2):
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return zones[0]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m8gn.large an interface takes at most 2 ENA queues: attaching with 4 is refused and leaves
    the interface detached, and the same attach with 2 succeeds and reads back 2 on the instance.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enaq-")
    zone = _zone(ec2)
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"the AMI parameter holds {ami!r}"

    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tags("vpc", marker))
    vpc_id = vpc["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                            ("InvalidVpcID.NotFound",)))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.61.4.0/24", AvailabilityZone=zone,
        TagSpecifications=_tags("subnet", marker),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                            ("InvalidSubnetID.NotFound",)))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned id {subnet_id!r}"
    )
    group_id = ec2.create_security_group(
        GroupName=marker, Description="sim2real ena queue interfaces", VpcId=vpc_id,
        TagSpecifications=_tags("security-group", marker),
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(lambda: ec2.delete_security_group(GroupId=group_id),
                                            ("InvalidGroup.NotFound",)))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), (
        f"CreateSecurityGroup returned id {group_id!r}"
    )

    # The spare interface exists before the instance, so its delete runs after the termination.
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Groups=[group_id], Description="sim2real ena queue spare",
        TagSpecifications=_tags("network-interface", marker),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
        ("InvalidNetworkInterfaceID.NotFound",)))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), (
        f"CreateNetworkInterface returned id {eni_id!r}"
    )

    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "Groups": [group_id],
                            "DeleteOnTermination": True, "EnaQueueCount": _PER_INTERFACE_MAX}],
        TagSpecifications=_tags("instance", marker) + _tags("volume", marker),
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned id {instance_id!r}"
    )
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    primary = [n for n in _instance(ec2, instance_id)["NetworkInterfaces"]
               if n["Attachment"]["DeviceIndex"] == 0]
    assert [n["Attachment"].get("EnaQueueCount") for n in primary] == [_PER_INTERFACE_MAX], (
        f"the primary interface launched with {_PER_INTERFACE_MAX} queues reads back {primary!r}"
    )

    over = _PER_INTERFACE_MAX * 2
    code, message = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=over))
    assert code == "InvalidParameterValue", f"attach with {over} queues gave {code!r}: {message!r}"
    assert message == (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}"
    ), f"attach with {over} queues said {message!r}"

    spare = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    assert spare["Status"] == "available" and "Attachment" not in spare, (
        f"the refused attach left the interface as {spare['Status']!r} with "
        f"{spare.get('Attachment')!r}"
    )

    ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1,
        EnaQueueCount=_PER_INTERFACE_MAX,
    )

    def _second():
        return [n for n in _instance(ec2, instance_id)["NetworkInterfaces"]
                if n["NetworkInterfaceId"] == eni_id]

    attached = _until(_second, lambda ns: bool(ns) and ns[0]["Attachment"]["Status"] == "attached",
                      "the second interface attached")
    assert attached[0]["Attachment"]["DeviceIndex"] == 1, f"attached as {attached!r}"
    assert attached[0]["Attachment"].get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"the interface attached with {_PER_INTERFACE_MAX} queues reads back {attached!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
