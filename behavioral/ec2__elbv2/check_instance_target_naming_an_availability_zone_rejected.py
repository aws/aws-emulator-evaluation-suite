"""instance-target-naming-an-availability-zone-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-target-naming-an-availability-zone-rejected"
GROUP = "target-registration"
SERVICES = ["ec2", "elbv2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TAG = {"Key": "sim2real", "Value": "instance-target-zone"}


def _deadline(ctx, cap: float, floor: float = 30.0) -> float:
    left = ctx.time_left()
    span = cap if left is None else max(floor, min(cap, left - 30.0))
    return time.monotonic() + span


def _terminate_and_wait(ctx, ec2, instance_id: str) -> None:
    """Terminate the instance and poll until it reads terminated."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    deadline = _deadline(ctx, 420.0)
    while True:
        try:
            res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
                return
            raise
        states = [i["State"]["Name"] for r in res for i in r["Instances"]]
        if states in ([], ["terminated"]):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {states!r} after terminate")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the registration to be refused, but it succeeded: {result!r}")


def _register(elb, tg_arn: str, targets: list) -> None:
    """Register, retrying while a just-launched instance is not yet visible to ELB."""
    delay = 2.0
    for attempt in range(10):
        try:
            elb.register_targets(TargetGroupArn=tg_arn, Targets=targets)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidTarget" or attempt == 9:
                raise
            time.sleep(delay)  # RunInstances is eventually consistent for other services
            delay = min(delay * 1.6, 10.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RegisterTargets refuses an instance target that names an AvailabilityZone, which only IP
    targets take; nothing is registered, and the same instance without the zone registers.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_TargetDescription.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    net = ctx.network()
    want = "t3.micro"
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [want]}],
        )["InstanceTypeOfferings"]
    }
    usable = [z for z in net.availability_zones if z in offered]
    assert usable, f"no network zone offers {want!r}; offerings were {sorted(offered)!r}"
    zone = usable[0]

    tg_name = ctx.unique_name("sim2real-iz-")
    tg_arn = elb.create_target_group(
        Name=tg_name, Protocol="HTTP", Port=80, VpcId=net.vpc_id, TargetType="instance",
        Tags=[_TAG],
    )["TargetGroups"][0]["TargetGroupArn"]

    def _drop_tg() -> None:
        try:
            elb.delete_target_group(TargetGroupArn=tg_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TargetGroupNotFound":
                raise

    ctx.on_cleanup(_drop_tg)
    assert re.fullmatch(
        rf"arn:aws[\w-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:targetgroup/{tg_name}/[0-9a-f]{{16}}",
        tg_arn,
    ), f"target group ARN has an unexpected shape: {tg_arn!r}"

    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    instance_id = ec2.run_instances(
        ImageId=ami, InstanceType=want, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{
            "DeviceIndex": 0, "SubnetId": net.subnets[zone],
            "Groups": [net.security_group_id], "AssociatePublicIpAddress": False,
        }],
        TagSpecifications=[
            {"ResourceType": "instance", "Tags": [_TAG, {"Key": "Name", "Value": tg_name}]},
            {"ResourceType": "volume", "Tags": [_TAG]},
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate_and_wait(ctx, ec2, instance_id), holds_earlier=True)
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"instance id shape: {instance_id!r}"

    got = _refusal(lambda: elb.register_targets(
        TargetGroupArn=tg_arn, Targets=[{"Id": instance_id, "AvailabilityZone": zone}]
    ))
    assert got == (
        "ValidationError", "If the target type is instance, you cannot override the Availability Zone"
    ), f"an instance target naming its zone gave {got!r}"

    listed = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    assert listed == [], f"the refused registration left targets behind: {listed!r}"

    # Positive control: the same instance without AvailabilityZone registers.
    _register(elb, tg_arn, [{"Id": instance_id}])
    listed = elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    assert [(d["Target"]["Id"], d["Target"]["Port"]) for d in listed] == [(instance_id, 80)], (
        f"after registering without a zone the group lists {[d['Target'] for d in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
