"""start-refresh-while-cancel-waits-on-held-launch-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-refresh-while-cancel-waits-on-held-launch-rejected"
GROUP = "instance-refresh"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_HOOK = "hold-launch"
_BUSY = "An Instance Refresh is already in progress and blocks the execution of this Instance Refresh."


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


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A default cancel waits for an in-flight launch: while a launch hook holds it, the refresh is
    Cancelling and a new StartInstanceRefresh is refused; once the hook is released the refresh is
    Cancelled and the identical start is accepted.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/cancel-instance-refresh.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/check-status-instance-refresh.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    net = ctx.network()
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    subnets = _subnets(ctx, ec2)

    tmpl_name = ctx.unique_name("sim2real-cancelwait-lt-")
    tmpl = ec2.create_launch_template(
        LaunchTemplateName=tmpl_name,
        LaunchTemplateData={
            "ImageId": image,
            "InstanceType": _TYPE,
            "NetworkInterfaces": [
                {"DeviceIndex": 0, "AssociatePublicIpAddress": False, "Groups": [net.security_group_id]}
            ],
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
                {"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": CHECK}]},
            ],
        },
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]
    ctx.on_cleanup(lambda tid=tmpl["LaunchTemplateId"]: _delete_template(ec2, tid))

    name = ctx.unique_name("sim2real-cancelwait-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": tmpl["LaunchTemplateId"], "Version": "$Latest"},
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

    prefs = {"MinHealthyPercentage": 100, "MaxHealthyPercentage": 200, "InstanceWarmup": 0}
    refresh_id = asg.start_instance_refresh(AutoScalingGroupName=name, Preferences=prefs)[
        "InstanceRefreshId"
    ]

    held = _wait(
        lambda: [m for m in _members(asg, name) if m["LifecycleState"] == "Pending:Wait"],
        lambda w: len(w) == 1,
        "a replacement held in Pending:Wait", 600,
    )[0]["InstanceId"]
    assert held != original, "the held instance must be the refresh's replacement, not the original"

    cancelled = asg.cancel_instance_refresh(AutoScalingGroupName=name)
    assert cancelled["InstanceRefreshId"] == refresh_id, (
        "CancelInstanceRefresh returned a different refresh id than the active one"
    )

    status = _wait(
        lambda: _status(asg, name, refresh_id),
        lambda s: s not in ("Pending", "InProgress"),
        "the refresh leaving InProgress after the cancel", 300,
    )
    assert status == "Cancelling", (
        f"with a launch held mid-flight a waiting cancel must read Cancelling, got {status!r}"
    )

    code_msg = _refusal(
        lambda: asg.start_instance_refresh(AutoScalingGroupName=name, Preferences=prefs)
    )
    assert code_msg == ("InstanceRefreshInProgress", _BUSY), (
        f"a start while the cancel waits must be refused as in progress, got {code_msg!r}"
    )

    ids = [r["InstanceRefreshId"] for r in _refreshes(asg, name)]
    assert ids == [refresh_id], f"the refused start must record no refresh; listed {len(ids)} ids"
    still = {m["InstanceId"]: m["LifecycleState"] for m in _members(asg, name)}
    assert still.get(held) == "Pending:Wait", (
        f"the held launch must still be Pending:Wait, members read {sorted(still.values())!r}"
    )
    assert _status(asg, name, refresh_id) == "Cancelling", "the refresh left Cancelling while held"

    asg.complete_lifecycle_action(
        AutoScalingGroupName=name,
        LifecycleHookName=_HOOK,
        InstanceId=held,
        LifecycleActionResult="CONTINUE",
    )
    final = _wait(
        lambda: _status(asg, name, refresh_id),
        lambda s: s == "Cancelled",
        "Cancelled after the held launch was released", 600,
    )
    assert final == "Cancelled", f"expected Cancelled, got {final!r}"

    again = asg.start_instance_refresh(AutoScalingGroupName=name, Preferences=prefs)
    second = again["InstanceRefreshId"]
    assert second != refresh_id, "the accepted start must create a new refresh id"
    listed = _wait(
        lambda: [r["InstanceRefreshId"] for r in _refreshes(asg, name)],
        lambda got: second in got,
        "the new refresh listing", 120,
    )
    assert sorted(listed) == sorted([refresh_id, second]), (
        f"the group must list exactly the cancelled and the new refresh, got {len(listed)} ids"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
