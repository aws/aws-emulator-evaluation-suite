"""launch-template-without-version-launches-the-default-version."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-without-version-launches-the-default-version"
GROUP = "launch-templates"
SERVICES = ["autoscaling"]

_AL2023 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_MARK = "sim2real-lt-variant"


def _ignore_only(undo, *absent_codes):
    """Wrap ``undo`` so the named not-found codes mean done and every other error propagates."""

    def _call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _call


def _until(ctx, probe, accept, about, cap_s=600.0):
    """Probe until ``accept`` is true of the result; fail with the last result at the deadline."""
    left = ctx.time_left()
    give_up = time.monotonic() + (cap_s if left is None else max(5.0, min(cap_s, left - 30.0)))
    while True:
        result = probe()
        if accept(result):
            return result
        if time.monotonic() > give_up:
            raise AssertionError(f"{about} never held; final probe gave {result!r}")
        time.sleep(2)


def _members(asg, name):
    """Instance id -> (lifecycle state, launch template version) as the group reports them."""
    rows = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    if not rows:
        return {}
    return {i["InstanceId"]: (i["LifecycleState"], (i.get("LaunchTemplate") or {}).get("Version"))
            for i in rows[0].get("Instances", [])}


def _variant_tags(ec2, ids):
    """Instance id -> the variant tag EC2 holds for it, read from EC2 rather than the group."""
    out = {}
    for res in ec2.describe_instances(InstanceIds=list(ids))["Reservations"]:
        for inst in res["Instances"]:
            out[inst["InstanceId"]] = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}.get(_MARK)
    return out


def _shut_group(ctx, asg, name):
    """Force-delete the group and wait for DescribeAutoScalingGroups to stop listing it."""
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)

    def _listed():
        return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]

    _until(ctx, _listed, lambda rows: rows == [], f"removal of group {name!r}", 900.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group naming its launch template with no Version launches from the template's default
    version, not its latest, and follows the default when ModifyLaunchTemplate moves it.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_LaunchTemplateSpecification.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    net = ctx.network()
    sold = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in sold]
    assert zones, f"no zone among {net.availability_zones!r} sells {_SIZE}"

    ami = ssm.get_parameter(Name=_AL2023)["Parameter"]["Value"]

    def _data(variant):
        return {
            "ImageId": ami,
            "InstanceType": _SIZE,
            "TagSpecifications": [{"ResourceType": "instance",
                                   "Tags": [{"Key": _MARK, "Value": variant}]}],
        }

    made = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-ltdef-lt-"),
        LaunchTemplateData=_data("first"),
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]
    lt_id = made["LaunchTemplateId"]
    assert re.fullmatch(r"lt-[0-9a-f]{17}", lt_id), f"the template id reads {lt_id!r}"
    ctx.on_cleanup(_ignore_only(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                "InvalidLaunchTemplateId.NotFound"))
    second = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, LaunchTemplateData=_data("second"),
    )["LaunchTemplateVersion"]
    assert second["VersionNumber"] == 2 and second["DefaultVersion"] is False, (
        f"the new version reads {second['VersionNumber']!r} default={second['DefaultVersion']!r}"
    )

    group = ctx.unique_name("sim2real-ltdef-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateId": lt_id},
        MinSize=0, MaxSize=2, DesiredCapacity=1,
        VPCZoneIdentifier=net.subnets[zones[0]],
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _shut_group(ctx, asg, group))

    early = _until(ctx, lambda: _members(asg, group),
                   lambda m: len(m) == 1 and all(s == "InService" for s, _ in m.values()),
                   "one InService instance")
    old_id = next(iter(early))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", old_id), f"the group lists instance id {old_id!r}"
    assert early[old_id][1] == "1", (
        f"while version 1 is the default the group launched version {early[old_id][1]!r}"
    )
    variants = _variant_tags(ec2, [old_id])
    assert variants == {old_id: "first"}, (
        f"EC2 holds variant {variants.get(old_id)!r} on the first instance, expected 'first'"
    )

    moved = ec2.modify_launch_template(LaunchTemplateId=lt_id, DefaultVersion="2")["LaunchTemplate"]
    assert moved["DefaultVersionNumber"] == 2, (
        f"the template's default is {moved['DefaultVersionNumber']!r} after the move, expected 2"
    )
    asg.set_desired_capacity(AutoScalingGroupName=group, DesiredCapacity=2)

    later = _until(ctx, lambda: _members(asg, group),
                   lambda m: len(m) == 2 and all(s == "InService" for s, _ in m.values()),
                   "two InService instances")
    new_ids = [i for i in later if i != old_id]
    assert len(new_ids) == 1, f"expected the first instance kept and one added, got {sorted(later)!r}"
    new_id = new_ids[0]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", new_id), f"the group lists instance id {new_id!r}"
    assert (later[old_id][1], later[new_id][1]) == ("1", "2"), (
        f"versions after the default moved: kept {later[old_id][1]!r}, added {later[new_id][1]!r}"
    )
    variants = _variant_tags(ec2, [old_id, new_id])
    assert (variants.get(old_id), variants.get(new_id)) == ("first", "second"), (
        f"EC2 variants after the move: kept {variants.get(old_id)!r}, added {variants.get(new_id)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
