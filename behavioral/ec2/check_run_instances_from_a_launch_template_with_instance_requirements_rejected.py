"""run-instances-from-a-launch-template-with-instance-requirements-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "run-instances-from-a-launch-template-with-instance-requirements-rejected"
GROUP = "launch-template-launch"
SERVICES = ["ec2"]

_TYPE = "t3.micro"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _tag_spec(resource_type: str, name: str) -> list:
    return [
        {
            "ResourceType": resource_type,
            "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
        }
    ]


def _zone(ec2) -> str:
    """An available Availability Zone that offers the instance type."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available Availability Zone offers {_TYPE}; offerings: {sorted(offered)!r}"
    return usable[0]


def _image(ec2) -> str:
    """The newest Amazon-owned Amazon Linux 2023 x86_64 image."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is available"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _delete_with_backoff(fn, gone: str) -> None:
    """Delete, retrying a dependency still held, with bounded backoff."""
    delay = 2.0
    for attempt in range(8):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _network(ctx, ec2, zone: str) -> str:
    """A tagged VPC with one subnet in ``zone``; both deletes registered at once."""
    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/16",
        TagSpecifications=_tag_spec("vpc", ctx.unique_name("sim2real-ir-vpc-")),
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        lambda: _delete_with_backoff(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")
    )
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.83.1.0/24",
        AvailabilityZone=zone,
        TagSpecifications=_tag_spec("subnet", ctx.unique_name("sim2real-ir-sub-")),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        lambda: _delete_with_backoff(
            lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"
        )
    )
    assert subnet_id.startswith("subnet-"), f"CreateSubnet returned {subnet_id!r}"
    return subnet_id


def _template(ctx, ec2, prefix: str, data: dict) -> str:
    """A tagged launch template; its delete registered at once."""
    name = ctx.unique_name(prefix)
    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData=data,
        TagSpecifications=_tag_spec("launch-template", name),
    )["LaunchTemplate"]
    lt_id = lt["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    assert lt_id.startswith("lt-") and lt["LaunchTemplateName"] == name, (
        f"CreateLaunchTemplate answered id {lt_id!r} name {lt['LaunchTemplateName']!r}"
    )
    return lt_id


def _terminate_any(ec2, subnet_id: str) -> None:
    """Terminate every instance in the check's own subnet and wait until each is terminated."""
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )
    ids = [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]
    if ids:
        ec2.terminate_instances(InstanceIds=ids)
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )


def _instances_in(ec2, subnet_id: str) -> list:
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )
    return [i["InstanceId"] for p in pages for r in p["Reservations"] for i in r["Instances"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances refuses a launch template that holds InstanceRequirements and launches nothing,
    while a template naming an InstanceType, or the request overriding InstanceType, passes DryRun.
    The refused launch is a real request, so the subnet read afterwards grades that nothing ran.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RequestLaunchTemplateData.html
    """
    ec2 = ctx.client("ec2")
    zone = _zone(ec2)
    image_id = _image(ec2)
    subnet_id = _network(ctx, ec2, zone)
    # Registered after the subnet so it runs before the subnet's delete.
    ctx.on_cleanup(lambda: _terminate_any(ec2, subnet_id))

    typed = _template(
        ctx, ec2, "sim2real-lt-typed-", {"ImageId": image_id, "InstanceType": _TYPE}
    )
    by_attributes = _template(
        ctx,
        ec2,
        "sim2real-lt-attrs-",
        {
            "ImageId": image_id,
            "InstanceRequirements": {
                "VCpuCount": {"Min": 1, "Max": 2},
                "MemoryMiB": {"Min": 512, "Max": 4096},
            },
        },
    )
    stored = ec2.describe_launch_template_versions(LaunchTemplateId=by_attributes)[
        "LaunchTemplateVersions"
    ][0]["LaunchTemplateData"]
    assert stored.get("InstanceRequirements", {}).get("VCpuCount") == {"Min": 1, "Max": 2}, (
        f"the attribute template stored InstanceRequirements {stored.get('InstanceRequirements')!r}"
    )
    assert "InstanceType" not in stored, f"the attribute template holds {stored.get('InstanceType')!r}"

    def launch(lt_id: str, dry_run: bool = True, **override):
        return lambda: ec2.run_instances(
            LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
            SubnetId=subnet_id,
            MinCount=1,
            MaxCount=1,
            DryRun=dry_run,
            TagSpecifications=_tag_spec("instance", ctx.unique_name("sim2real-ir-i-")),
            **override,
        )

    would_succeed = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
    control = _refusal(launch(typed))
    assert control == would_succeed, f"the typed template's dry run answered {control!r}"

    refused = _refusal(launch(by_attributes, dry_run=False))
    assert refused == (
        "InvalidParameterCombination",
        "Instance type not set. The launch template contains Instance Requirements, "
        "but no instance type has been selected",
    ), f"the attribute template's launch answered {refused!r}"

    overridden = _refusal(launch(by_attributes, InstanceType=_TYPE))
    assert overridden == would_succeed, (
        f"the attribute template with an InstanceType override answered {overridden!r}"
    )

    launched = _instances_in(ec2, subnet_id)
    assert launched == [], f"{len(launched)} instance(s) launched from the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
