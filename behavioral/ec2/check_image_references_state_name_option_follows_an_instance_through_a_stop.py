"""image-references-state-name-option-follows-an-instance-through-a-stop."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "image-references-state-name-option-follows-an-instance-through-a-stop"
GROUP = "image-references"
SERVICES = ["ec2"]

_KIND = "t3.micro"


def _al2023(ec2):
    """The newest Amazon-owned AL2023 x86_64 image."""
    imgs = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert imgs, "no Amazon-owned AL2023 x86_64 image is visible in this region"
    return max(imgs, key=lambda i: i["CreationDate"])["ImageId"]


def _usable_zone(ec2):
    offered = {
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
        if z["ZoneName"] in offered
    )
    assert up, f"no available zone offers {_KIND!r}"
    return up[0]


def _instance_refs(ec2, image, states):
    """ARNs of instances DescribeImageReferences ties to ``image`` under a state-name scope."""
    scope = [{
        "ResourceType": "ec2:Instance",
        "ResourceTypeOptions": [{"OptionName": "state-name", "OptionValues": states}],
    }]
    arns, token = set(), None
    while True:
        extra = {"NextToken": token} if token else {}
        page = ec2.describe_image_references(ImageIds=[image], ResourceTypes=scope, **extra)
        arns.update(r["Arn"] for r in page["ImageReferences"]
                    if r.get("ResourceType") == "ec2:Instance" and r.get("ImageId") == image)
        token = page.get("NextToken")
        if not token:
            return arns


def _settle(read, ok, what, limit_s=180.0):
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached within {limit_s}s")
        time.sleep(2)


def _gone_or_raise(undo, *codes):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _clear_subnet(ec2, subnet_id):
    """Delete the subnet, backing off while a terminated instance's interface lingers."""
    for n in range(8):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or n == 7:
                raise
        time.sleep(min(2 ** n, 20))


def _terminate(ec2, instance_id):
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )


def _partition(region):
    if region.startswith("cn-"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    return "aws"


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A state-name scope on ec2:Instance image references lists an instance only under its current
    state: under running while it runs, under stopped and no longer running once it is stopped.
    """
    ec2 = ctx.client("ec2")
    image = _al2023(ec2)
    zone = _usable_zone(ec2)
    marks = [{"Key": "sim2real", "Value": CHECK}]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_or_raise(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.62.8.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _clear_subnet(ec2, subnet_id))

    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_KIND, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=[
            {"ResourceType": "instance",
             "Tags": marks + [{"Key": "Name", "Value": ctx.unique_name("sim2real-imgref-state-")}]},
            {"ResourceType": "volume", "Tags": marks},
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, instance_id))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"instance id {instance_id!r} is not of the i- form"
    )
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    arn = f"arn:{_partition(ctx.region)}:ec2:{ctx.region}:{ctx.account}:instance/{instance_id}"

    _settle(lambda: _instance_refs(ec2, image, ["running"]), lambda s: arn in s,
            "the running instance appearing under state-name running")
    stopped_scope = _instance_refs(ec2, image, ["stopped"])
    assert arn not in stopped_scope, "a running instance is listed under state-name stopped"

    ec2.stop_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300}
    )
    _settle(lambda: _instance_refs(ec2, image, ["stopped"]), lambda s: arn in s,
            "the stopped instance appearing under state-name stopped")
    _settle(lambda: _instance_refs(ec2, image, ["running"]), lambda s: arn not in s,
            "the stopped instance leaving state-name running")
    both = _instance_refs(ec2, image, ["running", "stopped"])
    assert arn in both, "the instance is missing when the scope names both running and stopped"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
