"""delete-tags-without-tags-keeps-launch-template-aws-tags-on-the-instance."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-tags-without-tags-keeps-launch-template-aws-tags-on-the-instance"
GROUP = "tagging"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_LT_KEYS = {"aws:ec2launchtemplate:id", "aws:ec2launchtemplate:version"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_dependency(fn, attempts: int = 8) -> None:
    """Run a delete that answers DependencyViolation while an instance's network is released."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))


def _terminate(ec2, instance_id: str) -> None:
    """Terminate the instance and wait until it is gone, so its subnet can be deleted."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    # The stock waiter gives up on a still-pending instance; poll the state to its end instead.
    deadline = time.monotonic() + 420
    state = None
    while time.monotonic() < deadline:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
        if state == "terminated":
            return
        time.sleep(2)
    raise AssertionError(f"instance did not terminate within its cleanup budget; state {state!r}")


def _image(ec2) -> str:
    """The newest available Amazon Linux 2023 x86_64 image Amazon publishes."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone(ec2) -> str:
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
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _instance_tags(ec2, instance_id: str) -> dict[str, str]:
    out: dict[str, str] = {}
    pages = ec2.get_paginator("describe_tags").paginate(
        Filters=[{"Name": "resource-id", "Values": [instance_id]}]
    )
    for page in pages:
        for t in page["Tags"]:
            out[t["Key"]] = t["Value"]
    return out


def _poll(read, done, what: str, budget_s: float = 120.0):
    deadline = time.monotonic() + budget_s
    got = read()
    while not done(got):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {got!r}")
        time.sleep(2)
        got = read()
    return got


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteTags with no Tags removes every user-defined tag from an instance but keeps the
    aws:ec2launchtemplate:id and :version tags AWS put on it at launch from a launch template.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DeleteTags.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-dtn-")
    mark = {"Key": "sim2real", "Value": label}

    vpc_id = ec2.create_vpc(
        CidrBlock="10.74.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [mark]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(
            lambda v=vpc_id: _retry_dependency(lambda: ec2.delete_vpc(VpcId=v)),
            "InvalidVpcID.NotFound",
        )
    )
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.74.1.0/24",
        AvailabilityZone=_zone(ec2),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [mark]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(
            lambda s=subnet_id: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s)),
            "InvalidSubnetID.NotFound",
        )
    )
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned SubnetId {subnet_id!r}"
    )

    lt = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData={"ImageId": _image(ec2), "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [mark]}],
    )["LaunchTemplate"]
    lt_id = lt["LaunchTemplateId"]
    ctx.on_cleanup(
        _teardown(
            lambda i=lt_id: ec2.delete_launch_template(LaunchTemplateId=i),
            "InvalidLaunchTemplateId.NotFound",
        )
    )
    assert re.fullmatch(r"lt-[0-9a-f]{17}", lt_id), (
        f"CreateLaunchTemplate returned LaunchTemplateId {lt_id!r}"
    )

    instance_id = ec2.run_instances(
        MinCount=1,
        MaxCount=1,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"},
        SubnetId=subnet_id,
        TagSpecifications=[
            {
                "ResourceType": "instance",
                "Tags": [mark, {"Key": "Name", "Value": label}, {"Key": "role", "Value": "probe"}],
            }
        ],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(
        _teardown(lambda i=instance_id: _terminate(ec2, i), "InvalidInstanceID.NotFound")
    )
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        f"RunInstances returned InstanceId {instance_id!r}"
    )

    launched = _poll(
        lambda: _instance_tags(ec2, instance_id),
        lambda t: _LT_KEYS <= set(t) and {"sim2real", "Name", "role"} <= set(t),
        "the instance never listed its user and launch-template tags",
    )
    assert launched["aws:ec2launchtemplate:id"] == lt_id, (
        f"aws:ec2launchtemplate:id is {launched['aws:ec2launchtemplate:id']!r}, "
        f"expected the template's own id {lt_id!r}"
    )
    assert launched["aws:ec2launchtemplate:version"] == "1", (
        f"aws:ec2launchtemplate:version is {launched['aws:ec2launchtemplate:version']!r}"
    )

    # Put the ownership tag back before termination so the instance stays findable until gone.
    ctx.on_cleanup(
        _teardown(
            lambda i=instance_id: ec2.create_tags(Resources=[i], Tags=[mark]),
            "InvalidInstanceID.NotFound",
        )
    )
    ec2.delete_tags(Resources=[instance_id])
    remaining = _poll(
        lambda: _instance_tags(ec2, instance_id),
        lambda t: not ({"sim2real", "Name", "role"} & set(t)),
        "user-defined tags were still listed after DeleteTags with no Tags",
    )
    assert remaining == {k: launched[k] for k in _LT_KEYS}, (
        f"after DeleteTags with no Tags the instance lists {remaining!r}; "
        "only the two aws:ec2launchtemplate tags should remain"
    )

    def described_keys():
        inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]
        return {t["Key"] for t in inst["Instances"][0].get("Tags", [])}

    keys = _poll(described_keys, lambda k: k == _LT_KEYS, "DescribeInstances tag keys")
    assert keys == _LT_KEYS, f"DescribeInstances lists tag keys {sorted(keys)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
