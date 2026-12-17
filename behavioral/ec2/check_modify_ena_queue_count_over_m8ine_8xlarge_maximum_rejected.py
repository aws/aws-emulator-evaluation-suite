"""modify-ena-queue-count-over-m8ine-8xlarge-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-ena-queue-count-over-m8ine-8xlarge-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8ine.8xlarge"  # large-instance: its 32-queue interface maximum is the claim
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LAUNCHED_WITH = 16
_PER_INTERFACE_MAX = 32
# The next power of two above the maximum, so the request breaks the maximum alone.
_OVER = 64


def _answer(fn):
    """(result, code, message): what ``fn`` returned, or the code and message it was refused with."""
    try:
        return fn(), None, None
    except ClientError as exc:
        return None, exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _zone_offering(ec2, itype):
    """A zone reporting state available whose offerings include ``itype``."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    ready = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert ready, f"no available zone offers {itype!r}; offerings listed {sorted(offered)!r}"
    return ready[0]


def _remove(fn, absent_code, attempts=8):
    """Delete with backoff while the terminating instance still references the resource."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == absent_code:
                return
            if code != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 30))


def _discard_instance(ec2, instance_id):
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _primary(ec2, instance_id):
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    return next(n for n in inst["NetworkInterfaces"] if n["Attachment"]["DeviceIndex"] == 0)


def _queues_until(ec2, instance_id, want, budget_s=120.0):
    """The primary interface's EnaQueueCount, polled until it reads ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _primary(ec2, instance_id)["Attachment"].get("EnaQueueCount")
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c4", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a stopped m8ine.8xlarge, raising the primary interface's ENA queues to 64 is refused and
    keeps the launched 16; raising it to 32, the per-interface maximum, takes effect.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("sim2real-enaq-modify-")
    tagging = [{"Key": "sim2real", "Value": marker}]

    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} resolved to {image!r}, not an image id"
    zone = _zone_offering(ec2, _TYPE)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.97.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tagging}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.97.6.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagging}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _remove(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                   "InvalidSubnetID.NotFound"))

    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                            "EnaQueueCount": _LAUNCHED_WITH}],
        TagSpecifications=[{"ResourceType": kind, "Tags": tagging}
                           for kind in ("instance", "volume", "network-interface")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _discard_instance(ec2, instance_id))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    ec2.stop_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )

    primary = _primary(ec2, instance_id)
    eni_id = primary["NetworkInterfaceId"]
    attachment_id = primary["Attachment"]["AttachmentId"]
    assert primary["Attachment"].get("EnaQueueCount") == _LAUNCHED_WITH, (
        f"stopped instance reports {primary['Attachment'].get('EnaQueueCount')!r} queues, "
        f"expected the launched {_LAUNCHED_WITH}"
    )

    def change(queues):
        return ec2.modify_network_interface_attribute(
            NetworkInterfaceId=eni_id,
            Attachment={"AttachmentId": attachment_id, "EnaQueueCount": queues},
        )

    done, code, message = _answer(lambda: change(_OVER))
    assert done is None, (
        f"{_OVER} ENA queues exceed the {_TYPE} per-interface maximum of {_PER_INTERFACE_MAX}, "
        f"yet the change was accepted: {done!r}"
    )
    assert code == "InvalidParameterValue", f"over-maximum change refused with {code!r}: {message!r}"
    expected = (
        "The ENA queue count for an interface on network card 0 exceeds the maximum "
        f"allowed value of {_PER_INTERFACE_MAX}"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    kept = _primary(ec2, instance_id)["Attachment"].get("EnaQueueCount")
    assert kept == _LAUNCHED_WITH, f"after the refusal the interface holds {kept!r} queues"

    change(_PER_INTERFACE_MAX)
    raised = _queues_until(ec2, instance_id, _PER_INTERFACE_MAX)
    assert raised == _PER_INTERFACE_MAX, (
        f"after setting {_PER_INTERFACE_MAX} the interface reads {raised!r} queues"
    )
    via_eni = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]["Attachment"].get("EnaQueueCount")
    assert via_eni == _PER_INTERFACE_MAX, f"DescribeNetworkInterfaces shows {via_eni!r} queues"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
