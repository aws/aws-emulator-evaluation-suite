"""ena-queue-count-over-m8gb-2xlarge-interface-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-over-m8gb-2xlarge-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8gb.2xlarge"
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_PER_INTERFACE_MAX = 8
# The next power of two: the smallest count that breaks only the per-interface maximum.
_OVER = 16


def _refusal(fn):
    """(result, code, message): the result when ``fn`` succeeds, else its refusal."""
    try:
        return fn(), None, None
    except ClientError as exc:
        return None, exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _zone_for(ec2, itype):
    """An available zone that offers ``itype``; zone names are per-account, so none is fixed."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {itype!r}; offerings were {sorted(offered)!r}"
    return zones[0]


def _gone_ok(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _delete_when_free(fn, not_found, attempts=8):
    """Delete a network resource, backing off while a terminating instance still holds it."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 30))


def _terminate(ec2, instance_id):
    _gone_ok(lambda: ec2.terminate_instances(InstanceIds=[instance_id]),
             "InvalidInstanceID.NotFound")
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _tagged_instances(ec2, marker):
    found = []
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[
            {"Name": "tag:sim2real", "Values": [marker]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
        ]
    )
    for page in pages:
        for reservation in page["Reservations"]:
            found.extend(i["InstanceId"] for i in reservation["Instances"])
    return found


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m8gb.2xlarge a launch whose primary interface asks for 16 ENA queues is refused and
    starts nothing, while 8 queues, the per-interface maximum, launches and reads back as 8.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("sim2real-enaq-m8gb-")
    tag_list = [{"Key": "sim2real", "Value": marker}]

    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} resolved to {image!r}, not an image id"
    zone = _zone_for(ec2, _TYPE)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag_list}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                             "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.91.4.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag_list}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                             "InvalidSubnetID.NotFound"))

    def launch(queues):
        return ec2.run_instances(
            ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                                "EnaQueueCount": queues}],
            TagSpecifications=[{"ResourceType": kind, "Tags": tag_list}
                               for kind in ("instance", "volume", "network-interface")],
        )

    accepted, code, message = _refusal(lambda: launch(_OVER))
    if accepted is not None:
        stray = accepted["Instances"][0]["InstanceId"]
        ctx.on_cleanup(lambda: _terminate(ec2, stray))
        raise AssertionError(
            f"{_OVER} ENA queues exceed the {_TYPE} per-interface maximum of "
            f"{_PER_INTERFACE_MAX}, yet RunInstances launched an instance"
        )
    assert code == "InvalidParameterValue", f"over-maximum launch refused with {code!r}: {message!r}"
    expected = (
        "The ENA queue count for an interface on network card 0 exceeds the maximum "
        f"allowed value of {_PER_INTERFACE_MAX}"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"
    leaked = _tagged_instances(ec2, marker)
    assert leaked == [], f"the refused launch left instance(s) behind: {len(leaked)} found"

    reservation = launch(_PER_INTERFACE_MAX)
    instance_id = reservation["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    described = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    assert described["InstanceType"] == _TYPE, f"instance type read back {described['InstanceType']!r}"
    interfaces = described["NetworkInterfaces"]
    assert len(interfaces) == 1, f"expected one interface, found {len(interfaces)}"
    eni_id = interfaces[0]["NetworkInterfaceId"]
    on_instance = interfaces[0]["Attachment"].get("EnaQueueCount")
    assert on_instance == _PER_INTERFACE_MAX, (
        f"DescribeInstances reports {on_instance!r} ENA queues, expected {_PER_INTERFACE_MAX}"
    )

    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    on_eni = eni["Attachment"].get("EnaQueueCount")
    assert on_eni == _PER_INTERFACE_MAX, (
        f"DescribeNetworkInterfaces reports {on_eni!r} ENA queues, expected {_PER_INTERFACE_MAX}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
