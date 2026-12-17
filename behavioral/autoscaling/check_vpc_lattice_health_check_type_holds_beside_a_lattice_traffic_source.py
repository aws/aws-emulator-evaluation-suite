"""vpc-lattice-health-check-type-holds-beside-a-lattice-traffic-source."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-lattice-health-check-type-holds-beside-a-lattice-traffic-source"
GROUP = "health-checks"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _lattice_status(lattice, arn: str) -> str:
    """The Lattice target group's status, or GONE once it no longer exists."""
    try:
        return lattice.get_target_group(targetGroupIdentifier=arn)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_lattice_group(lattice, arn: str) -> None:
    """Delete the Lattice target group once it is settled and wait until it is gone."""
    _wait_for(lambda: _lattice_status(lattice, arn), lambda s: s in ("ACTIVE", "GONE"),
              budget_s=300, what="the Lattice target group settling before its delete")
    if _lattice_status(lattice, arn) == "ACTIVE":
        lattice.delete_target_group(targetGroupIdentifier=arn)
    _wait_for(lambda: _lattice_status(lattice, arn), lambda s: s == "GONE", budget_s=300,
              what="the Lattice target group being deleted")


def _vpc_delete(ec2, vpc: str, *, attempts: int = 9) -> None:
    """Delete the VPC, backing off while a just-deleted Lattice target group still holds it."""
    for attempt in range(attempts):
        try:
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 30))


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _drop_group(asg, name: str) -> None:
    """Force-delete the group and wait until it is gone, so the Lattice target group is free."""
    if not _groups(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(lambda: _groups(asg, name), lambda g: g == [], budget_s=600,
              what="the Auto Scaling group being deleted")


def _sources(asg, name: str) -> dict:
    """Traffic source identifier to (type, state) for the group."""
    out, token = {}, None
    while True:
        kw = {"NextToken": token} if token else {}
        page = asg.describe_traffic_sources(AutoScalingGroupName=name, **kw)
        out.update({s["Identifier"]: (s["Type"], s["State"]) for s in page["TrafficSources"]})
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A group attached to a VPC Lattice target group takes VPC_LATTICE as its health check type on
    create and on update, while the value in another case is refused and creates no group.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/health-checks-overview.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-vpc-lattice.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    lattice = ctx.client("vpc-lattice")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(CidrBlock="10.67.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _vpc_delete(ec2, vpc), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, "the region lists no available zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.67.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    target_group = lattice.create_target_group(
        name=ctx.unique_name("sim2real-lhc-")[:40].lower(),
        type="INSTANCE",
        config={"port": 80, "protocol": "HTTP", "vpcIdentifier": vpc},
        tags={"sim2real": CHECK},
    )["arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_lattice_group(lattice, target_group),
                             "ResourceNotFoundException"))
    _wait_for(lambda: _lattice_status(lattice, target_group), lambda s: s == "ACTIVE",
              budget_s=300, what="the Lattice target group becoming ACTIVE")

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-lhc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template, LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": label}])
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))

    base = {
        "LaunchTemplate": {"LaunchTemplateName": template},
        "MinSize": 0, "MaxSize": 1, "DesiredCapacity": 0, "VPCZoneIdentifier": subnet,
        "TrafficSources": [{"Identifier": target_group, "Type": "vpc-lattice"}],
        "HealthCheckGracePeriod": 120,
        "Tags": [{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    }

    wrong_case = ctx.unique_name("sim2real-lhc-bad-")
    ctx.on_cleanup(lambda: _drop_group(asg, wrong_case))
    code, msg = _refusal(lambda: asg.create_auto_scaling_group(
        AutoScalingGroupName=wrong_case, HealthCheckType="vpc_lattice", **base))
    assert (code, msg) == ("ValidationError", "Valid health check types are: [EC2, ELB, EBS, VPC_LATTICE]."), (
        f"HealthCheckType 'vpc_lattice' was answered {code!r}: {msg!r}")
    assert _groups(asg, wrong_case) == [], "the refused create left a group behind"

    name = ctx.unique_name("sim2real-lhc-")
    asg.create_auto_scaling_group(AutoScalingGroupName=name, HealthCheckType="VPC_LATTICE", **base)
    ctx.on_cleanup(lambda: _drop_group(asg, name))

    group = _groups(asg, name)[0]
    assert (group["HealthCheckType"], group["HealthCheckGracePeriod"]) == ("VPC_LATTICE", 120), (
        f"the group reads HealthCheckType={group['HealthCheckType']!r}, "
        f"grace={group['HealthCheckGracePeriod']!r}")
    attached = _wait_for(lambda: _sources(asg, name),
                         lambda s: s.get(target_group, (None, None))[1] in ("Added", "InService"),
                         budget_s=300, what="the Lattice target group finishing its attachment")
    assert attached[target_group][0] == "vpc-lattice", (
        f"the traffic source is typed {attached[target_group][0]!r}, expected 'vpc-lattice'")

    asg.update_auto_scaling_group(AutoScalingGroupName=name, HealthCheckType="EC2")
    assert _groups(asg, name)[0]["HealthCheckType"] == "EC2", "updating to EC2 did not clear VPC_LATTICE"

    asg.update_auto_scaling_group(AutoScalingGroupName=name, HealthCheckType="VPC_LATTICE")
    restored = _groups(asg, name)[0]["HealthCheckType"]
    assert restored == "VPC_LATTICE", f"updating to VPC_LATTICE reads back {restored!r}"

    asg.update_auto_scaling_group(AutoScalingGroupName=name, HealthCheckType="EBS,VPC_LATTICE")
    combined = _groups(asg, name)[0]["HealthCheckType"]
    assert combined == "EBS,VPC_LATTICE", f"the combined health check type reads back {combined!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
