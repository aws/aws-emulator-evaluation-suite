"""group-instance-starts-unprotected-and-terminate-is-rejected-only-while-protected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-instance-starts-unprotected-and-terminate-is-rejected-only-while-protected"
GROUP = "termination-protection"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"


def _poll(what, read, *, budget_s):
    """Return the first truthy ``read()``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _refused(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _latest_al2023(ec2):
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert found, "the region lists no Amazon-owned AL2023 x86_64 image"
    return max(found, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet_for_type(ec2, net):
    offers = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = [z for z in net.availability_zones if z in offers]
    assert usable, f"none of the network's zones offers {_TYPE}: {sorted(offers)!r}"
    return net.subnets[usable[0]]


def _protection(ec2, instance_id):
    return ec2.describe_instance_attribute(
        InstanceId=instance_id, Attribute="disableApiTermination")["DisableApiTermination"]["Value"]


def _state(ec2, instance_id):
    found = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
             for i in r["Instances"]]
    assert len(found) == 1, f"describe_instances returned {len(found)} entries for one id"
    return found[0]["State"]["Name"]


def _unprotect(ec2, instance_id):
    if _state(ec2, instance_id) != "terminated":
        ec2.modify_instance_attribute(InstanceId=instance_id, DisableApiTermination={"Value": False})


def _remove_group(asg, ec2, name, budget_s):
    """Force-delete the group, then wait until it and its instances are gone."""
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    if not groups:
        return
    members = [i["InstanceId"] for i in groups[0]["Instances"]]
    if groups[0].get("Status") != "Delete in progress":
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _poll("group deletion", lambda: not asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], budget_s=budget_s)
    for iid in members:
        _poll("termination of a group member", lambda i=iid: _state(ec2, i) == "terminated",
              budget_s=budget_s)


def _remove_template(ec2, template_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


def _in_service(asg, name):
    return [i["InstanceId"]
            for g in asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
            for i in g["Instances"] if i["LifecycleState"] == "InService"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An instance a group launches from a template that leaves DisableApiTermination unset starts
    unprotected; once protection is on, TerminateInstances is refused with OperationNotPermitted and
    the instance keeps running, and with it off again the same call ends it and the group replaces it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/Using_ChangingDisableAPITermination.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-asgtp-")

    subnet = _subnet_for_type(ec2, net)
    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": _latest_al2023(ec2),
            "InstanceType": _TYPE,
            "NetworkInterfaces": [{"DeviceIndex": 0, "AssociatePublicIpAddress": False,
                                   "Groups": [net.security_group_id], "DeleteOnTermination": True}],
            "TagSpecifications": [{"ResourceType": "volume",
                                   "Tags": [{"Key": "sim2real", "Value": name}]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["LaunchTemplate"]
    lt_id = lt["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=lt_id: _remove_template(ec2, t))
    assert lt_id.startswith("lt-"), f"launch template id has an unexpected form: {lt_id!r}"

    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        MinSize=1, MaxSize=1, DesiredCapacity=1, VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True,
               "ResourceId": name, "ResourceType": "auto-scaling-group"}],
    )
    ctx.on_cleanup(lambda: _remove_group(asg, ec2, name, _cap(ctx, 900.0)))

    first = _poll("one in-service instance", lambda: _in_service(asg, name), budget_s=_cap(ctx, 600.0))
    assert len(first) == 1, f"{len(first)} instances in service, expected 1"
    first_id = first[0]
    assert first_id.startswith("i-"), f"instance id has an unexpected form: {first_id!r}"
    _poll("the first instance running", lambda: _state(ec2, first_id) == "running",
          budget_s=_cap(ctx, 300.0))

    initial = _protection(ec2, first_id)
    assert initial is False, f"a fresh group instance reports disableApiTermination {initial!r}"

    ec2.modify_instance_attribute(InstanceId=first_id, DisableApiTermination={"Value": True})
    ctx.on_cleanup(lambda i=first_id: _unprotect(ec2, i))
    _poll("protection reading true", lambda: _protection(ec2, first_id) is True,
          budget_s=_cap(ctx, 60.0))

    got = _refused(lambda: ec2.terminate_instances(InstanceIds=[first_id]))
    code, text = got
    assert code == "OperationNotPermitted", f"terminating a protected instance answered {got!r}"
    assert text == (f"The instance '{first_id}' may not be terminated. Modify its "
                    f"'disableApiTermination' instance attribute and try again."), (
        f"the refusal's message was {text!r}")
    still = _state(ec2, first_id)
    assert still == "running", f"the refused terminate left the instance {still!r}"

    ec2.modify_instance_attribute(InstanceId=first_id, DisableApiTermination={"Value": False})
    _poll("protection reading false", lambda: _protection(ec2, first_id) is False,
          budget_s=_cap(ctx, 60.0))
    ended = ec2.terminate_instances(InstanceIds=[first_id])["TerminatingInstances"]
    assert [e["InstanceId"] for e in ended] == [first_id], (
        f"terminate answered for {len(ended)} instance(s), expected the one sent")
    _poll("the first instance terminated", lambda: _state(ec2, first_id) == "terminated",
          budget_s=_cap(ctx, 300.0))

    replacement = _poll("a replacement in service", lambda: [
        i for i in _in_service(asg, name) if i != first_id], budget_s=_cap(ctx, 900.0))
    assert len(replacement) == 1, f"{len(replacement)} replacements in service, expected 1"
    second_id = replacement[0]
    assert second_id.startswith("i-"), f"replacement id has an unexpected form: {second_id!r}"
    _poll("the replacement running", lambda: _state(ec2, second_id) == "running",
          budget_s=_cap(ctx, 300.0))
    again = _protection(ec2, second_id)
    assert again is False, f"the replacement instance reports disableApiTermination {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
