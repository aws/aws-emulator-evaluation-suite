"""rollback-of-a-refresh-cancelled-without-waiting-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rollback-of-a-refresh-cancelled-without-waiting-rejected"
GROUP = "instance-refresh"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_HOOK = "hold-launch"
_NO_ACTIVE_HEAD = "No in progress or baking Instance Refresh found for Auto Scaling group "


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {got!r}")


def _wait(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _members(asg, name: str) -> list:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return groups[0]["Instances"] if groups else []


def _refreshes(asg, name: str) -> list:
    found, token = [], None
    for _ in range(20):
        kwargs = {"AutoScalingGroupName": name, **({"NextToken": token} if token else {})}
        page = asg.describe_instance_refreshes(**kwargs)
        found.extend(page["InstanceRefreshes"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("DescribeInstanceRefreshes kept returning NextToken after 20 pages")


def _status(asg, name: str, refresh_id: str) -> str:
    found = asg.describe_instance_refreshes(
        AutoScalingGroupName=name, InstanceRefreshIds=[refresh_id]
    )["InstanceRefreshes"]
    assert len(found) == 1, f"refresh lookup by id returned {len(found)} records"
    return found[0]["Status"]


def _subnets(ctx, ec2) -> list:
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    picked = [net.subnets[z] for z in net.availability_zones if z in offered]
    assert picked, f"no zone of the network offers {_TYPE}; offered {sorted(offered)!r}"
    return picked


def _gone(exc: ClientError) -> bool:
    """Auto Scaling answers a missing group with ValidationError naming it not found."""
    err = exc.response["Error"]
    return err["Code"] == "ValidationError" and "not found" in err.get("Message", "")


def _delete_group(asg, name: str) -> None:
    """Force-delete the group and wait until it no longer lists, so its instances are gone."""
    try:
        asg.cancel_instance_refresh(AutoScalingGroupName=name, WaitForTransitioningInstances=False)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ActiveInstanceRefreshNotFound" and not _gone(exc):
            raise
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if not _gone(exc):
            raise
    deadline = time.monotonic() + 900
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed 900s after ForceDelete")
        time.sleep(5)  # poll-interval: group deletion terminates instances over minutes


def _delete_template(ec2, template_id: str) -> None:
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


def _pinned_version(asg, name: str) -> str:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(groups) == 1, f"the group lookup returned {len(groups)} groups"
    return groups[0]["LaunchTemplate"]["Version"]


def _held(asg, name: str, before: set) -> str:
    """The one new member a launch hook holds in Pending:Wait."""
    return _wait(
        lambda: [m["InstanceId"] for m in _members(asg, name)
                 if m["LifecycleState"] == "Pending:Wait" and m["InstanceId"] not in before],
        lambda w: len(w) == 1,
        "a new member held in Pending:Wait", 600,
    )[0]


def _release(asg, name: str, instance: str) -> None:
    asg.complete_lifecycle_action(
        AutoScalingGroupName=name, LifecycleHookName=_HOOK,
        InstanceId=instance, LifecycleActionResult="CONTINUE",
    )


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RollbackInstanceRefresh rolls an active refresh back to RollbackSuccessful, but once a
    refresh is Cancelled without waiting there is nothing to roll back: the call is refused and
    the cancelled record and the group's pinned version stay as they were.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/instance-refresh-rollback.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/cancel-instance-refresh.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    net = ctx.network()
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    subnets = _subnets(ctx, ec2)

    data = {
        "ImageId": image,
        "InstanceType": _TYPE,
        "NetworkInterfaces": [
            {"DeviceIndex": 0, "AssociatePublicIpAddress": False, "Groups": [net.security_group_id]}
        ],
        "TagSpecifications": [
            {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
        ],
    }
    tmpl = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-rbcancel-lt-"),
        LaunchTemplateData=data,
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]
    tid = tmpl["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=tid: _delete_template(ec2, t))
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=tid, SourceVersion="1", LaunchTemplateData={"InstanceType": _TYPE},
        VersionDescription="second",
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert v2 == 2, f"the second template version is numbered {v2!r}, expected 2"

    name = ctx.unique_name("sim2real-rbcancel-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": tid, "Version": "1"},
        MinSize=1,
        MaxSize=2,
        DesiredCapacity=1,
        VPCZoneIdentifier=",".join(subnets),
        HealthCheckGracePeriod=0,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False,
               "ResourceId": name, "ResourceType": "auto-scaling-group"}],
    )
    ctx.on_cleanup(lambda n=name: _delete_group(asg, n), holds_earlier=True)

    first = _wait(
        lambda: _members(asg, name),
        lambda m: len(m) == 1 and m[0]["LifecycleState"] == "InService",
        "one InService member", 600,
    )
    original = first[0]["InstanceId"]
    asg.put_lifecycle_hook(
        AutoScalingGroupName=name,
        LifecycleHookName=_HOOK,
        LifecycleTransition="autoscaling:EC2_INSTANCE_LAUNCHING",
        HeartbeatTimeout=1800,
        DefaultResult="CONTINUE",
    )

    start = {
        "AutoScalingGroupName": name,
        "DesiredConfiguration": {"LaunchTemplate": {"LaunchTemplateId": tid, "Version": "2"}},
        "Preferences": {"MinHealthyPercentage": 100, "MaxHealthyPercentage": 200,
                        "InstanceWarmup": 0},
    }
    rolled = asg.start_instance_refresh(**start)["InstanceRefreshId"]
    held_a = _held(asg, name, {original})
    back = asg.rollback_instance_refresh(AutoScalingGroupName=name)
    assert back["InstanceRefreshId"] == rolled, "the rollback named a different refresh id"
    _release(asg, name, held_a)
    status = _wait(
        lambda: _status(asg, name, rolled),
        lambda s: s == "RollbackSuccessful",
        "RollbackSuccessful for the active refresh", 900,
    )
    assert status == "RollbackSuccessful", f"expected RollbackSuccessful, got {status!r}"
    settled = _wait(
        lambda: {m["InstanceId"]: m["LifecycleState"] for m in _members(asg, name)},
        lambda m: list(m.values()) == ["InService"],
        "one InService member after the rollback", 600,
    )
    assert _pinned_version(asg, name) == "1", "the rollback must leave the group on version 1"

    cancelled = asg.start_instance_refresh(**start)["InstanceRefreshId"]
    held_b = _held(asg, name, set(settled))
    asg.cancel_instance_refresh(AutoScalingGroupName=name, WaitForTransitioningInstances=False)
    final = _wait(
        lambda: _status(asg, name, cancelled),
        lambda s: s == "Cancelled",
        "Cancelled without waiting", 300,
    )
    assert final == "Cancelled", f"expected Cancelled, got {final!r}"

    code, message = _refusal(lambda: asg.rollback_instance_refresh(AutoScalingGroupName=name))
    assert code == "ActiveInstanceRefreshNotFound", (
        f"rolling back a cancelled refresh must be refused as having no active refresh, got {code!r}"
    )
    assert message.startswith(_NO_ACTIVE_HEAD) and message.endswith("."), (
        f"unexpected no-active-refresh message {message!r}"
    )
    assert message[len(_NO_ACTIVE_HEAD):-1] == name, "the refusal must name the group it was sent for"
    records = {r["InstanceRefreshId"]: r["Status"] for r in _refreshes(asg, name)}
    assert records == {rolled: "RollbackSuccessful", cancelled: "Cancelled"}, (
        f"the refused rollback must change no record, statuses read {sorted(records.values())!r}"
    )
    assert _pinned_version(asg, name) == "1", "the refused rollback must leave the group on version 1"
    _release(asg, name, held_b)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
