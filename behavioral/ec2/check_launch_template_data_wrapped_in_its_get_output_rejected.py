"""launch-template-data-wrapped-in-its-get-output-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-data-wrapped-in-its-get-output-rejected"
GROUP = "launch-templates"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _instance(ec2, instance_id: str) -> dict | None:
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        # A just-launched id can be briefly unknown to DescribeInstances.
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None
    return found[0]["Instances"][0]


def _wait_state(ec2, instance_id: str, want: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        seen = _instance(ec2, instance_id)
        if seen and seen["State"]["Name"] == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"instance never reached {want!r}; last read {seen!r}")
        time.sleep(2)


def _terminate_and_wait(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _wait_state(ec2, instance_id, "terminated", 600)


def _zone(ec2, subnets: dict[str, str]) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(set(subnets) & offered)
    assert usable, f"no zone of the network offers {_TYPE}; network zones {sorted(subnets)!r}"
    return usable[0]


def _template_names(ec2, name: str) -> list[str]:
    try:
        found = ec2.describe_launch_templates(LaunchTemplateNames=[name])["LaunchTemplates"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateName.NotFoundException":
            raise
        return []
    return [t["LaunchTemplateName"] for t in found]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateLaunchTemplate refuses GetLaunchTemplateData's output nested under its top-level
    LaunchTemplateData key, and its inner object verbatim (the zone by name and id); with the zone
    named once, the inner object makes a template that stores the instance's image and type.
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    zone = _zone(ec2, net.subnets)
    name = ctx.unique_name("sim2real-ltget-")

    sg = ec2.create_security_group(
        GroupName=name,
        Description="sim2real instance with no ingress",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": name}]}
        ],
    )["GroupId"]
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg), f"CreateSecurityGroup returned id {sg!r}"
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound")
    )

    launched = ec2.run_instances(
        ImageId=_AMI, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        SubnetId=net.subnets[zone], SecurityGroupIds=[sg],
        TagSpecifications=[
            {"ResourceType": rt, "Tags": [{"Key": "sim2real", "Value": name}]}
            for rt in ("instance", "volume")
        ],
    )
    instance_id = launched["Instances"][0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned id {instance_id!r}"
    )
    ctx.on_cleanup(
        _teardown(lambda: _terminate_and_wait(ec2, instance_id), "InvalidInstanceID.NotFound"),
        holds_earlier=True,
    )
    live = _wait_state(ec2, instance_id, "running", 600)
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", live["ImageId"]), (
        f"the instance's ImageId is {live['ImageId']!r}"
    )

    got = ec2.get_launch_template_data(InstanceId=instance_id)
    data = got["LaunchTemplateData"]
    assert "LaunchTemplateData" not in data, f"the inner object nests itself: {sorted(data)!r}"
    assert data.get("ImageId") == live["ImageId"], (
        f"GetLaunchTemplateData ImageId {data.get('ImageId')!r} is not the instance's image"
    )

    # The output wrapped whole: the query names LaunchTemplateData.LaunchTemplateData.<member>.
    wrapped = ctx.unique_name("sim2real-ltwrap-")

    def _nest(request, **_):
        request.data["LaunchTemplateData.LaunchTemplateData.ImageId"] = data["ImageId"]
        request.data["LaunchTemplateData.LaunchTemplateData.InstanceType"] = data["InstanceType"]

    hook = "before-sign.ec2.CreateLaunchTemplate"
    ec2.meta.events.register(hook, _nest, unique_id=wrapped)
    try:
        refused = _refusal(lambda: ec2.create_launch_template(
            LaunchTemplateName=wrapped, LaunchTemplateData={},
        ))
    finally:
        ec2.meta.events.unregister(hook, unique_id=wrapped)
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=wrapped),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    assert refused == ("UnknownParameter", "The parameter LaunchTemplateData is not recognized"), (
        f"launch template data nested under LaunchTemplateData answered {refused!r}"
    )
    assert _template_names(ec2, wrapped) == [], "the refused request left a launch template"

    # The inner object verbatim names the zone twice, by name and by id, and is refused too.
    placement = data.get("Placement") or {}
    assert placement.get("AvailabilityZone") == zone and placement.get("AvailabilityZoneId"), (
        f"GetLaunchTemplateData Placement was {placement!r}, expected the zone by name and id"
    )
    verbatim = ctx.unique_name("sim2real-ltverb-")
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=verbatim),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    both = _refusal(lambda: ec2.create_launch_template(
        LaunchTemplateName=verbatim, LaunchTemplateData=data,
    ))
    assert both == (
        "InvalidParameterCombination",
        "You cannot specify a value for AvailabilityZone and AvailabilityZoneId in the same"
        " request. Specify either a AvailabilityZoneId or an AvailabilityZone and try again.",
    ), f"the verbatim GetLaunchTemplateData object answered {both!r}"
    assert _template_names(ec2, verbatim) == [], "the refused request left a launch template"

    # Positive control: the same object with the zone named once creates the template.
    usable = {**data, "Placement": {k: v for k, v in placement.items()
                                    if k != "AvailabilityZoneId"}}
    created = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=usable,
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": name}]}
        ],
    )["LaunchTemplate"]
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", created["LaunchTemplateId"]), (
        f"CreateLaunchTemplate returned id {created['LaunchTemplateId']!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=created["LaunchTemplateId"]),
        "InvalidLaunchTemplateId.NotFound",
    ))
    version = ec2.describe_launch_template_versions(
        LaunchTemplateId=created["LaunchTemplateId"], Versions=["$Latest"],
    )["LaunchTemplateVersions"][0]
    stored = version["LaunchTemplateData"]
    assert version["VersionNumber"] == 1, f"the new template's version is {version['VersionNumber']!r}"
    assert stored.get("ImageId") == live["ImageId"], (
        f"the template stores image {stored.get('ImageId')!r}, not the instance's"
    )
    assert stored.get("InstanceType") == _TYPE, (
        f"the template stores instance type {stored.get('InstanceType')!r}, expected {_TYPE!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
