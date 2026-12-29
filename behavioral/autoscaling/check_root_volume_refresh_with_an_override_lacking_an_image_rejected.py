"""root-volume-refresh-with-an-override-lacking-an-image-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "root-volume-refresh-with-an-override-lacking-an-image-rejected"
GROUP = "instance-refresh"
SERVICES = ["autoscaling"]

_TYPES = ("t3.nano", "t3a.nano")
_FAMILY = "al2023-ami-2023.*-kernel-6.1-x86_64"


def _error(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _image(ec2):
    rows = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": [_FAMILY]}, {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert rows, f"no available Amazon-owned image matches {_FAMILY!r} in this region"
    image = max(rows, key=lambda r: r["CreationDate"])["ImageId"]
    assert re.fullmatch(r"ami-[a-z0-9]{1,17}", image), f"image id {image!r} is not of the ami- form"
    return image


def _refreshes(asg, name):
    return asg.describe_instance_refreshes(AutoScalingGroupName=name)["InstanceRefreshes"]


def _settled(asg, name, refresh_id, budget_s):
    """Poll the refresh until it reaches a terminal status and return that status."""
    terminal = {"Successful", "Failed", "Cancelled", "RollbackSuccessful", "RollbackFailed"}
    deadline = time.monotonic() + budget_s
    while True:
        rows = [r for r in _refreshes(asg, name) if r["InstanceRefreshId"] == refresh_id]
        status = rows[0]["Status"] if rows else None
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"refresh still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _overrides(asg, name):
    group = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    return group["MixedInstancesPolicy"]["LaunchTemplate"]["Overrides"]


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90.0))


def _drop_group(asg, name, budget_s):
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError" or "not found" not in exc.response[
                "Error"]["Message"]:
            raise
    deadline = time.monotonic() + budget_s
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still listed {budget_s:.0f}s after its delete")
        time.sleep(2)


def _drop_template(ec2, template_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ReplaceRootVolume refresh whose desired mixed instances policy leaves one override without
    an ImageId is refused, starting nothing; with an ImageId on every override it runs and applies.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_LaunchTemplateOverrides.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-rrv-")
    image = _image(ec2)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPES[0]},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=template_id: _drop_template(ec2, t))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", template_id), (
        f"launch template id {template_id!r} is not of the lt- form")

    def policy(imaged):
        return {"LaunchTemplate": {
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "1"},
            "Overrides": [dict({"InstanceType": t}, **({"ImageId": image} if t in imaged else {}))
                          for t in _TYPES],
        }}

    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MixedInstancesPolicy=policy(()),
        MinSize=0, MaxSize=0, DesiredCapacity=0, VPCZoneIdentifier=net.subnet_ids[0],
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True,
               "ResourceId": name, "ResourceType": "auto-scaling-group"}],
    )
    ctx.on_cleanup(lambda n=name: _drop_group(asg, n, _cap(ctx, 300.0)))

    def refresh(imaged):
        return asg.start_instance_refresh(
            AutoScalingGroupName=name, Strategy="ReplaceRootVolume",
            DesiredConfiguration={"MixedInstancesPolicy": policy(imaged)})

    refused = _error(lambda: refresh(_TYPES[:1]))
    assert refused == ("ValidationError", (
            "The request isn't valid. All overrides in the mixed instances policy specified in the "
            "desired configuration must contain an image ID. Specify image IDs for each override "
            "and try again.")), (
        f"a root-volume refresh with an override lacking an image was refused with {refused!r}")
    after_refusal = _refreshes(asg, name)
    assert after_refusal == [], f"the refused refresh left refreshes behind: {after_refusal!r}"
    unchanged = _overrides(asg, name)
    assert unchanged == [{"InstanceType": t} for t in _TYPES], (
        f"after the refusal the group describes its overrides as {unchanged!r}")

    refresh_id = refresh(_TYPES)["InstanceRefreshId"]
    # The API reference's sample response gives the refresh id as a UUID.
    uuid_form = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    assert re.fullmatch(uuid_form, refresh_id), (
        f"the accepted refresh returned id {refresh_id!r}, not a UUID")
    status = _settled(asg, name, refresh_id, _cap(ctx, 300.0))
    assert status == "Successful", f"the accepted refresh on an empty group ended {status!r}"
    applied = _overrides(asg, name)
    assert applied == [{"InstanceType": t, "ImageId": image} for t in _TYPES], (
        f"after the refresh succeeded the group describes its overrides as {applied!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
