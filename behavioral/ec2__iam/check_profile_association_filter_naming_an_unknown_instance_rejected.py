"""profile-association-filter-naming-an-unknown-instance-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "profile-association-filter-naming-an-unknown-instance-rejected"
GROUP = "instance-profile-associations"
SERVICES = ["ec2", "iam"]

_TYPE = "t3.micro"
_LABEL = [{"Key": "sim2real", "Value": "profile-association-unknown-instance"}]
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, ok, what: str, budget_s: float = 240.0):
    """Poll ``read()`` until ``ok(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _associations(ec2, instance_id: str) -> list:
    pages = ec2.get_paginator("describe_iam_instance_profile_associations").paginate(
        Filters=[{"Name": "instance-id", "Values": [instance_id]}])
    return [a for page in pages for a in page["IamInstanceProfileAssociations"]]


def _zone(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE!r}; offerings were {sorted(offered)!r}"
    return usable[0]


def _image(ec2) -> str:
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "architecture", "Values": ["x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no Amazon Linux 2023 x86_64 image is published in this Region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(lambda: ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]
           ["Instances"][0]["State"]["Name"], lambda s: s == "terminated",
           f"instance {instance_id} terminating", budget_s=300.0)


def _launch(ec2, image: str, subnet: str, profile_arn: str) -> str:
    """RunInstances, retried while the new instance profile is not yet visible to EC2."""
    for attempt in range(10):
        try:
            return ec2.run_instances(
                ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
                IamInstanceProfile={"Arn": profile_arn},
                MetadataOptions={"HttpTokens": "required"},
                TagSpecifications=[{"ResourceType": "instance", "Tags": _LABEL},
                                   {"ResourceType": "volume", "Tags": _LABEL}],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValue" or "iamInstanceProfile" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("the new instance profile never became usable by RunInstances")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """The instance-id filter of DescribeIamInstanceProfileAssociations refuses an instance id that
    never existed, while the same filter lists the own instance's associated profile.
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-pa-")

    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                    Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    profile_arn = iam.create_instance_profile(
        InstanceProfileName=name, Tags=_LABEL)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:instance-profile/{re.escape(name)}",
                        profile_arn), "CreateInstanceProfile answered an ARN not naming this profile"
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=name, RoleName=name), "NoSuchEntity"))

    vpc_id = ec2.create_vpc(CidrBlock="10.83.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _LABEL}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), "CreateVpc answered an id not shaped vpc-<hex>"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.83.1.0/24",
                                  AvailabilityZone=_zone(ec2), TagSpecifications=[
                                      {"ResourceType": "subnet", "Tags": _LABEL}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        "CreateSubnet answered an id not shaped subnet-<hex>")

    instance_id = _launch(ec2, _image(ec2), subnet_id, profile_arn)
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance_id), (
        "RunInstances answered an instance id not shaped i-<hex>")

    own = _until(lambda: _associations(ec2, instance_id),
                 lambda a: len(a) == 1 and a[0]["State"] == "associated",
                 "the own instance's association listing as associated")
    assert own[0]["InstanceId"] == instance_id, f"association names {own[0]['InstanceId']!r}"
    association_id = own[0]["AssociationId"]
    assert re.fullmatch(r"iip-assoc-[0-9a-f]{8,17}", association_id), (
        f"association id {association_id!r} is not shaped iip-assoc-<hex>")
    assert own[0]["IamInstanceProfile"]["Arn"] == profile_arn, (
        f"association carries profile {own[0]['IamInstanceProfile']['Arn']!r}, not {profile_arn!r}")

    unknown = "i-0123456789abcdef0"
    got = _refusal(lambda: _associations(ec2, unknown))
    assert got == ("InvalidParameterValue",
                   f"A filter with an invalid instance-id of '{unknown}' was given"), (
        f"filtering associations by an unknown instance id answered {got!r}")

    still = _associations(ec2, instance_id)
    assert [a["AssociationId"] for a in still] == [association_id], (
        f"the own instance's associations changed to {still!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
