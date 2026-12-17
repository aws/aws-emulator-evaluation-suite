"""attach-ena-queue-count-over-m8gn-12xlarge-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-ena-queue-count-over-m8gn-12xlarge-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8gn.12xlarge"  # large-instance: its 64-queue interface maximum and 192-queue pool are the claim
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_DEFAULT_PER_INTERFACE = 16
_PER_INTERFACE_MAX = 64
# The next power of two above the maximum, so only the maximum is broken.
_OVER = 128


def _outcome(fn):
    """(result, code, message): the result on success, the error code and message on refusal."""
    try:
        return fn(), None, None
    except ClientError as exc:
        return None, exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _offering_zone(ec2, itype):
    """A zone in state available that offers ``itype``."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {itype!r}; offered in {sorted(offered)!r}"
    return usable[0]


def _retry_while_held(fn, missing_code, attempts=8):
    """A delete retried with backoff while a detaching or terminating instance holds the target."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == missing_code:
                return
            if code not in ("DependencyViolation", "InvalidNetworkInterface.InUse") or (
                attempt == attempts - 1
            ):
                raise
            time.sleep(min(2 ** attempt, 30))


def _end_instance(ec2, instance_id):
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _interface(ec2, eni_id):
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]


def _until_attached(ec2, eni_id, budget_s=120.0):
    deadline = time.monotonic() + budget_s
    while True:
        eni = _interface(ec2, eni_id)
        if eni.get("Attachment", {}).get("Status") == "attached":
            return eni
        if time.monotonic() > deadline:
            raise AssertionError(
                f"interface never reached attached; last attachment {eni.get('Attachment')!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Attaching a network interface to a running m8gn.12xlarge with 128 ENA queues is refused and
    leaves it detached; 64, the per-interface maximum, attaches and reads back as 64.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("sim2real-enaq-attach-")
    labels = [{"Key": "sim2real", "Value": marker}]

    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} gave {image!r}, not an image id"
    zone = _offering_zone(ec2, _TYPE)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.93.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_while_held(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                             "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.93.8.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_while_held(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                             "InvalidSubnetID.NotFound"))

    # Created before the instance so its delete runs after the instance has terminated.
    extra_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description="sim2real secondary interface",
        TagSpecifications=[{"ResourceType": "network-interface", "Tags": labels}],
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _retry_while_held(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=extra_id),
        "InvalidNetworkInterfaceID.NotFound"))

    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[{"ResourceType": kind, "Tags": labels}
                           for kind in ("instance", "volume", "network-interface")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _end_instance(ec2, instance_id))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    def attach(queues):
        return ec2.attach_network_interface(
            NetworkInterfaceId=extra_id, InstanceId=instance_id, DeviceIndex=1,
            EnaQueueCount=queues,
        )

    done, code, message = _outcome(lambda: attach(_OVER))
    assert done is None, (
        f"{_OVER} ENA queues exceed the {_TYPE} maximum of {_PER_INTERFACE_MAX} per interface, "
        f"yet the attach succeeded: {done!r}"
    )
    assert code == "InvalidParameterValue", f"over-maximum attach refused with {code!r}: {message!r}"
    expected = (
        "The ENA queue count for an interface on network card 0 exceeds the maximum "
        f"allowed value of {_PER_INTERFACE_MAX}"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    after_refusal = _interface(ec2, extra_id)
    assert after_refusal["Status"] == "available" and "Attachment" not in after_refusal, (
        f"the refused attach changed the interface: status {after_refusal['Status']!r}, "
        f"attachment {after_refusal.get('Attachment')!r}"
    )

    attachment_id = attach(_PER_INTERFACE_MAX)["AttachmentId"]
    attached = _until_attached(ec2, extra_id)
    assert attached["Attachment"]["AttachmentId"] == attachment_id, "a different attachment was read"
    assert attached["Attachment"].get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"attached interface reports {attached['Attachment'].get('EnaQueueCount')!r} ENA queues, "
        f"expected {_PER_INTERFACE_MAX}"
    )

    seen = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    by_index = {n["Attachment"]["DeviceIndex"]: n for n in seen["NetworkInterfaces"]}
    assert sorted(by_index) == [0, 1], f"instance shows device indexes {sorted(by_index)!r}"
    assert by_index[1]["NetworkInterfaceId"] == extra_id, "device index 1 is not the attached ENI"
    assert by_index[1]["Attachment"].get("EnaQueueCount") == _PER_INTERFACE_MAX, (
        f"instance view of device 1 shows {by_index[1]['Attachment'].get('EnaQueueCount')!r} queues"
    )
    primary = by_index[0]["Attachment"].get("EnaQueueCount", _DEFAULT_PER_INTERFACE)
    assert primary == _DEFAULT_PER_INTERFACE, (
        f"primary interface launched without a count holds {primary!r} queues, "
        f"expected the default {_DEFAULT_PER_INTERFACE}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
