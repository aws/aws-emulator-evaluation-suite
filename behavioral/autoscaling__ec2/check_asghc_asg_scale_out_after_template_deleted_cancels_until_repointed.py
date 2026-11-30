"""asghc-asg-scale-out-after-template-deleted-cancels-until-repointed."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asghc-asg-scale-out-after-template-deleted-cancels-until-repointed"
GROUP = "reference"
SERVICES = ["autoscaling", "ec2"]

_TEARDOWN_DEADLINE_S = 600
_AL2023_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TERMINAL_ACTIVITY = ("Successful", "Failed", "Cancelled")


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Raising desired capacity after EC2 deletes the group's launch template is accepted, not
    refused: the activity cancels with EC2's own not-found message, desired capacity sticks
    unmet with no instance, and only repointing the group at a real template lets it launch.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    tok = ctx.unique_name("sim2real-asghc-")
    net = _network(ctx, tok)
    sg = _security_group(ctx, tok, net["vpc"])
    lt = _launch_template(ctx, tok, sg)
    name = f"{tok}-group"
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=2, DesiredCapacity=0,
        VPCZoneIdentifier=net["subnet"],
        LaunchTemplate={"LaunchTemplateId": lt["id"], "Version": "$Latest"},
        Tags=[{"Key": "sim2real", "Value": "asghc", "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _drain_asg(ctx, name))

    before = _group(ctx, name)
    assert before["LaunchTemplate"]["LaunchTemplateId"] == lt["id"], (
        f"the control group's template reference did not resolve: {before.get('LaunchTemplate')!r}")

    ec2.delete_launch_template(LaunchTemplateId=lt["id"])
    code, msg = _error(lambda: ec2.describe_launch_templates(LaunchTemplateIds=[lt["id"]]))
    want_gone_msg = "At least one of the launch templates specified in the request does not exist."
    assert (code, msg) == ("InvalidLaunchTemplateId.NotFound", want_gone_msg), (
        f"EC2 still describes the deleted template {lt['id']!r}: got ({code!r}, {msg!r})")

    after_delete = _group(ctx, name)
    assert after_delete["LaunchTemplate"]["LaunchTemplateId"] == lt["id"], (
        "the group's stale reference should survive EC2's delete, but Auto Scaling answered "
        f"{after_delete.get('LaunchTemplate')!r}")

    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=1, HonorCooldown=False)
    cancelled = _poll(lambda: _latest_settled(asg, name, exclude_id=None), lambda a: a is not None,
                      timeout_s=180.0, interval_s=5.0, description="scale-out activity settles")
    assert cancelled["StatusCode"] == "Cancelled", f"the scale-out activity answered {cancelled!r}"
    assert cancelled["Progress"] == 100, f"a cancelled activity stalled part-way: {cancelled!r}"
    want_msg = f"The specified launch template, with template ID {lt['id']}, does not exist."
    assert cancelled["StatusMessage"] == want_msg, (
        f"cancellation message: {cancelled['StatusMessage']!r}, wanted {want_msg!r}")

    stalled = _group(ctx, name)
    assert stalled["DesiredCapacity"] == 1, (
        f"a cancelled launch should leave desired capacity unmet at 1: got {stalled['DesiredCapacity']!r}")
    assert stalled["Instances"] == [], f"the group lists an instance despite the cancellation: {stalled['Instances']!r}"
    assert _live_instances(ctx, name) == [], "EC2 shows a live instance despite the cancelled launch"

    fixed = _launch_template(ctx, f"{tok}-fixed", sg)
    asg.update_auto_scaling_group(
        AutoScalingGroupName=name, LaunchTemplate={"LaunchTemplateId": fixed["id"], "Version": "$Latest"})
    asg.set_desired_capacity(AutoScalingGroupName=name, DesiredCapacity=2, HonorCooldown=False)
    launched = _poll(lambda: _latest_settled(asg, name, exclude_id=cancelled["ActivityId"]),
                     lambda a: a is not None, timeout_s=300.0, interval_s=10.0,
                     description="repaired scale-out activity settles")
    assert launched["StatusCode"] == "Successful", f"the repaired scale-out answered {launched!r}"
    live = _poll(lambda: _live_instances(ctx, name), lambda l: len(l) >= 1, timeout_s=180.0,
                interval_s=10.0, description="EC2 shows the launched instance")
    assert len(live) >= 1, f"no EC2 instance appeared after repointing the group: {live!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result. Raises on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s. Last: {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple[str, str]:
    """(code, message) fn() raises; raises itself when the call succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _latest_settled(asg, name: str, *, exclude_id: str | None) -> dict | None:
    """The newest scaling activity, once it is not the excluded one and has left InProgress."""
    acts = asg.describe_scaling_activities(AutoScalingGroupName=name)["Activities"]
    if not acts or acts[0]["ActivityId"] == exclude_id or acts[0]["StatusCode"] not in _TERMINAL_ACTIVITY:
        return None
    return acts[0]


def _tagspec(kind: str, name: str) -> list[dict]:
    """Tag at create, in the same call: an EC2 resource's only cleanup handle is its tag."""
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "asghc"}]}]


def _teardown(undo, *, retry_on: tuple[str, ...] = (), not_found: tuple[str, ...] = (),
              timeout_s: float = 120.0, interval_s: float = 5.0):
    """Delete, retrying only the named transient codes; a NotFound is success; anything else raises."""
    def run_undo() -> None:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code not in retry_on or time.monotonic() >= deadline:
                    raise
                time.sleep(interval_s)
    return run_undo


def _usable_az(ctx, itype: str = "t3.micro") -> str:
    """An AZ that is available AND offers the instance type — both halves are load-bearing."""
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available AZ offers {itype!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _network(ctx, tok: str, cidr: str = "172.25.0.0/16", subnet_cidr: str = "172.25.0.0/23") -> dict:
    """The stack's VPC and its one isolated /23 subnet (no IGW, no NAT), torn down in reverse."""
    ec2 = ctx.client("ec2")
    az = _usable_az(ctx)
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", tok))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc),
                             retry_on=("DependencyViolation",), not_found=("InvalidVpcID.NotFound",)))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=subnet_cidr, AvailabilityZone=az,
                               TagSpecifications=_tagspec("subnet", tok))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             retry_on=("DependencyViolation",), not_found=("InvalidSubnetID.NotFound",)))
    return {"vpc": vpc, "subnet": subnet, "az": az}


def _security_group(ctx, tok: str, vpc: str) -> str:
    """The stack's instance security group: default rules are enough — this check is not about them."""
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=tok, Description="sim2real asghc probe", VpcId=vpc,
        TagSpecifications=_tagspec("security-group", tok))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg),
                             retry_on=("DependencyViolation",), not_found=("InvalidGroup.NotFound",)))
    return sg


def _ami(ctx) -> str:
    """Latest Amazon Linux 2023 x86_64 AMI, from the public SSM parameter (as the CDK app does)."""
    return ctx.client("ssm").get_parameter(Name=_AL2023_PARAM)["Parameter"]["Value"]


def _launch_template(ctx, tok: str, sg: str) -> dict:
    """A minimal t3.micro AL2023 launch template, deletable even while a group references it."""
    ec2 = ctx.client("ec2")
    data = {"ImageId": _ami(ctx), "InstanceType": "t3.micro", "SecurityGroupIds": [sg],
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                {"Key": "Name", "Value": tok}, {"Key": "sim2real", "Value": "asghc"}]}]}
    lt = ec2.create_launch_template(LaunchTemplateName=tok, LaunchTemplateData=data,
                                    TagSpecifications=_tagspec("launch-template", tok))
    lt_id = lt["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             not_found=("InvalidLaunchTemplateId.NotFound",
                                        "InvalidLaunchTemplateId.NotFoundException")))
    return {"id": lt_id, "name": tok}


def _drain_asg(ctx, name: str) -> None:
    """Scale to 0, force-delete, and wait until EC2 itself no longer lists a live instance."""
    asg = ctx.client("autoscaling")
    if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        return  # never created, or already deleted
    _teardown(lambda: asg.update_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, DesiredCapacity=0),
        retry_on=("ScalingActivityInProgress",), timeout_s=60)()
    _teardown(lambda: asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True),
              retry_on=("ScalingActivityInProgress", "ResourceInUse"), timeout_s=120)()
    _poll(lambda: (asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])
                   ["AutoScalingGroups"], _live_instances(ctx, name)),
          lambda r: not r[0] and not r[1], timeout_s=_TEARDOWN_DEADLINE_S, interval_s=10.0,
          description=f"asg {name} and its instances gone")


def _live_instances(ctx, asg_name: str) -> list[str]:
    """Instance ids EC2 reports in a non-terminated state under the group's launch tag."""
    out: list[str] = []
    for page in ctx.client("ec2").get_paginator("describe_instances").paginate(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [asg_name]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]}]):
        out.extend(i["InstanceId"] for r in page["Reservations"] for i in r["Instances"])
    return sorted(out)


def _group(ctx, name: str) -> dict:
    groups = ctx.client("autoscaling").describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"DescribeAutoScalingGroups({name!r}) returned {len(groups)} groups"
    return groups[0]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
