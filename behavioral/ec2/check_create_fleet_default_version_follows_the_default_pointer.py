"""create-fleet-default-version-follows-the-default-pointer."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-fleet-default-version-follows-the-default-pointer"
GROUP = "fleet-launch-templates"
SERVICES = ["ec2"]

_FIRST_TYPE = "t3.micro"
_SECOND_TYPE = "t3.nano"
_VERSION_TAG = "aws:ec2launchtemplate:version"


def _tagspec(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}


def _gone_ok(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_undo


def _zone_for_both(ec2) -> str:
    offered = None
    for kind in (_FIRST_TYPE, _SECOND_TYPE):
        found = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [kind]}],
            )["InstanceTypeOfferings"]
        }
        offered = found if offered is None else offered & found
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers both {_FIRST_TYPE} and {_SECOND_TYPE}: {sorted(offered)!r}"
    return zones[0]


def _al2023_image(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
        ],
    )["Images"]
    assert images, "no available Amazon-owned AL2023 x86_64 image was described"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _retire(ec2, fleet_ids: list[str], instance_ids: list[str]) -> None:
    """Delete the fleets with their instances, then wait until every instance is terminated."""
    if fleet_ids:
        failed = ec2.delete_fleets(FleetIds=list(fleet_ids), TerminateInstances=True)["UnsuccessfulFleetDeletions"]
        failed = [f for f in failed if f.get("Error", {}).get("Code") != "fleetIdDoesNotExist"]
        if failed:
            raise AssertionError(f"fleet deletion failed: {failed!r}")
    if not instance_ids:
        return
    ec2.terminate_instances(InstanceIds=list(instance_ids))
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=list(instance_ids), WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


def _launch(ec2, template_id: str, subnet_id: str, fleets: list[str], launched: list[str], name: str) -> str:
    answer = ec2.create_fleet(
        Type="instant",
        LaunchTemplateConfigs=[{
            "LaunchTemplateSpecification": {"LaunchTemplateId": template_id, "Version": "$Default"},
            "Overrides": [{"SubnetId": subnet_id}],
        }],
        TargetCapacitySpecification={"TotalTargetCapacity": 1, "DefaultTargetCapacityType": "on-demand"},
        TagSpecifications=[_tagspec("fleet", name)],
    )
    fleets.append(answer["FleetId"])
    ids = [i for entry in answer.get("Instances", []) for i in entry.get("InstanceIds", [])]
    launched.extend(ids)
    assert re.fullmatch(r"fleet-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", answer["FleetId"]), (
        f"CreateFleet returned FleetId {answer['FleetId']!r}"
    )
    assert answer.get("Errors") == [] and len(ids) == 1, (
        f"an instant fleet of one should launch one instance: errors {answer.get('Errors')!r}, ids {len(ids)}"
    )
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", ids[0]), f"CreateFleet returned InstanceId {ids[0]!r}"
    return ids[0]


def _described(ec2, instance_id: str) -> dict:
    deadline = time.monotonic() + 120
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            found = []
        if found and found[0]["Instances"]:
            return found[0]["Instances"][0]
        assert time.monotonic() < deadline, "the launched instance never became describable"
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instant fleet naming launch template version $Default launches the default version,
    not the newest one, and follows the default once it is moved to another version.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_FleetLaunchTemplateSpecificationRequest.html
    """
    ec2 = ctx.client("ec2")
    zone = _zone_for_both(ec2)
    image_id = _al2023_image(ec2)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.77.0.0/16", TagSpecifications=[_tagspec("vpc", ctx.unique_name("sim2real-fleetdef-vpc"))]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.77.1.0/24", AvailabilityZone=zone,
        TagSpecifications=[_tagspec("subnet", ctx.unique_name("sim2real-fleetdef-sn"))],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"CreateSubnet returned SubnetId {subnet_id!r}"

    template_name = ctx.unique_name("sim2real-fleetdef-lt")
    template_id = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={
            "ImageId": image_id,
            "InstanceType": _FIRST_TYPE,
            "TagSpecifications": [_tagspec("instance", template_name), _tagspec("volume", template_name)],
        },
        TagSpecifications=[_tagspec("launch-template", template_name)],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", template_id), (
        f"CreateLaunchTemplate returned LaunchTemplateId {template_id!r}"
    )
    second = ec2.create_launch_template_version(
        LaunchTemplateId=template_id, SourceVersion="1", LaunchTemplateData={"InstanceType": _SECOND_TYPE}
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert second == 2, f"the second version of a new template should be number 2, got {second!r}"

    fleets: list[str] = []
    launched: list[str] = []
    ctx.on_cleanup(lambda: _retire(ec2, fleets, launched))

    template = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"][0]
    pointers = (template["DefaultVersionNumber"], template["LatestVersionNumber"])
    assert pointers == (1, 2), f"expected default 1 and latest 2 before any launch, got {pointers!r}"

    first = _described(ec2, _launch(ec2, template_id, subnet_id, fleets, launched, ctx.unique_name("sim2real-fleetdef-f1")))
    seen = (first["InstanceType"], {t["Key"]: t["Value"] for t in first.get("Tags", [])}.get(_VERSION_TAG))
    assert seen == (_FIRST_TYPE, "1"), f"$Default with default 1 launched (type, version tag) {seen!r}"

    ec2.modify_launch_template(LaunchTemplateId=template_id, DefaultVersion="2")
    moved = ec2.describe_launch_templates(LaunchTemplateIds=[template_id])["LaunchTemplates"][0]
    assert moved["DefaultVersionNumber"] == 2, f"default should now be 2, got {moved['DefaultVersionNumber']!r}"

    later = _described(ec2, _launch(ec2, template_id, subnet_id, fleets, launched, ctx.unique_name("sim2real-fleetdef-f2")))
    seen = (later["InstanceType"], {t["Key"]: t["Value"] for t in later.get("Tags", [])}.get(_VERSION_TAG))
    assert seen == (_SECOND_TYPE, "2"), f"$Default with default 2 launched (type, version tag) {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
