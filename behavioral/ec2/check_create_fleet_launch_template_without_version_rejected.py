"""create-fleet-launch-template-without-version-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-launch-template-without-version-rejected"
GROUP = "fleet-validation"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_TAG_KEY = "sim2real"
_DRY_RUN = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
_TEMPLATE_ID = re.compile(r"lt-[0-9a-f]{17}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused, but it returned {result!r}")


def _network(ctx, ec2, tag_value: str) -> str:
    """A VPC and one subnet in a zone that offers the instance type."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": [{"Key": _TAG_KEY, "Value": tag_value}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.74.2.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                             "InvalidSubnetID.NotFound"))
    return subnet_id


def _tagged_instances(ec2, tag_value: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": f"tag:{_TAG_KEY}", "Values": [tag_value]}])
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


def _refused_fleet(ctx, ec2, tag_value: str, kwargs: dict, what: str):
    """The (code, message) CreateFleet is refused with; an accepted fleet is torn down, then raises."""
    try:
        made = ec2.create_fleet(**kwargs)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    fleet_id = made.get("FleetId")

    def _undo(f=fleet_id):
        if f:
            ec2.delete_fleets(FleetIds=[f], TerminateInstances=True)
        strays = _tagged_instances(ec2, tag_value)
        if strays:
            ec2.terminate_instances(InstanceIds=strays)
            ec2.get_waiter("instance_terminated").wait(
                InstanceIds=strays, WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    ctx.on_cleanup(_teardown(_undo, "InvalidFleetId.NotFound"), holds_earlier=True)
    raise AssertionError(f"CreateFleet {what} was accepted: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFleet refuses a launch template specification that names the template but no Version,
    a check its dry run skips; naming a Version moves the refusal to that version, and nothing is launched.
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-fleetver-")
    subnet_id = _network(ctx, ec2, name)
    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]

    template = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={
            "ImageId": ami, "InstanceType": _TYPE,
            "TagSpecifications": [{"ResourceType": "instance",
                                   "Tags": [{"Key": _TAG_KEY, "Value": name}]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": _TAG_KEY, "Value": name}]}],
    )["LaunchTemplate"]
    template_id = template["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda t=template_id: ec2.delete_launch_template(LaunchTemplateId=t),
                             "InvalidLaunchTemplateId.NotFound"))
    assert _TEMPLATE_ID.fullmatch(template_id), f"CreateLaunchTemplate returned id {template_id!r}"

    def request(spec: dict, dry_run: bool) -> dict:
        return dict(
            DryRun=dry_run, Type="instant",
            LaunchTemplateConfigs=[{"LaunchTemplateSpecification": spec,
                                    "Overrides": [{"SubnetId": subnet_id}]}],
            TargetCapacitySpecification={"TotalTargetCapacity": 1,
                                         "DefaultTargetCapacityType": "on-demand"},
        )

    control = _refusal(lambda: ec2.create_fleet(
        **request({"LaunchTemplateId": template_id, "Version": "$Latest"}, True)))
    assert control == _DRY_RUN, f"the request with Version $Latest must pass a dry run: got {control!r}"

    # The dry run does not apply the Version rule; only the request itself is refused.
    unversioned = request({"LaunchTemplateId": template_id}, False)
    dry = _refusal(lambda: ec2.create_fleet(**{**unversioned, "DryRun": True}))
    assert dry == _DRY_RUN, f"a dry run of the request with no Version: expected {_DRY_RUN!r}, got {dry!r}"

    got = _refused_fleet(ctx, ec2, name, unversioned, "with no launch template Version")
    expected = ("MissingParameter", "Version in LaunchTemplateSpecification is missing.")
    assert got == expected, f"CreateFleet with no launch template Version: expected {expected!r}, got {got!r}"

    # The same request naming a Version is read past that rule, to the version it names.
    versioned = _refused_fleet(ctx, ec2, name, request({"LaunchTemplateId": template_id, "Version": "99"}, False),
                               "naming a Version the template lacks")
    absent = ("InvalidLaunchTemplateId.VersionNotFound",
              f"Could not find the specified version 99 for the launch template with ID {template_id}.")
    assert versioned == absent, f"CreateFleet naming Version 99: expected {absent!r}, got {versioned!r}"

    launched = _tagged_instances(ec2, name)
    assert launched == [], f"no instance may come from these requests, found {len(launched)} tagged instance(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
