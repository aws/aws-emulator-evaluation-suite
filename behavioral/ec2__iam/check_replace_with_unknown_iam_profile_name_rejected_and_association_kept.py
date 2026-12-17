"""replace-with-unknown-iam-profile-name-rejected-and-association-kept."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-with-unknown-iam-profile-name-rejected-and-association-kept"
GROUP = "iam-ec2-boundary"
SERVICES = ["ec2", "iam"]

_TYPE = "t3.micro"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
})


def _tag_spec(kind: str, name: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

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
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {result!r}")


def _until(read, ok, budget_s: float, what: str):
    """Poll ``read`` until ``ok`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _profile(ctx, iam, name: str) -> str:
    """A role and an instance profile holding it, both named ``name``; returns the profile ARN."""
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])[
        "InstanceProfile"
    ]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(
        _teardown(lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name), "NoSuchEntity")
    )
    return arn


def _latest_al2023(ec2) -> str:
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "DescribeImages returned no Amazon Linux 2023 x86_64 image owned by amazon"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_for(ec2) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[{"Name": "instance-type", "Values": [_TYPE]}]
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(Filters=[{"Name": "state", "Values": ["available"]}])[
            "AvailabilityZones"
        ]
        if z["ZoneName"] in offered
    )
    assert usable, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    return usable[0]


def _launch(ec2, image_id: str, subnet_id: str, profile_arn: str, name: str) -> str:
    """RunInstances, retried while a fresh instance profile is not yet visible to EC2."""
    for attempt in range(10):
        try:
            return ec2.run_instances(
                ImageId=image_id, InstanceType=_TYPE, SubnetId=subnet_id, MinCount=1, MaxCount=1,
                IamInstanceProfile={"Arn": profile_arn},
                TagSpecifications=[_tag_spec("instance", name), _tag_spec("volume", name)],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _associated(ec2, instance_id: str) -> list:
    pages = ec2.get_paginator("describe_iam_instance_profile_associations").paginate(
        Filters=[{"Name": "instance-id", "Values": [instance_id]}, {"Name": "state", "Values": ["associated"]}]
    )
    return [
        (a["AssociationId"], a["IamInstanceProfile"]["Arn"])
        for page in pages
        for a in page["IamInstanceProfileAssociations"]
    ]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ReplaceIamInstanceProfileAssociation naming an instance profile IAM does not hold is refused and
    the instance keeps its profile; naming a real profile swaps it to that profile's IAM ARN.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/attach-iam-role.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-iprep")
    first_arn = _profile(ctx, iam, f"{name}-one")
    second_arn = _profile(ctx, iam, f"{name}-two")
    absent = f"{name}-never"

    image_id = _latest_al2023(ec2)
    zone = _zone_for(ec2)
    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=[_tag_spec("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.8.0/24", AvailabilityZone=zone, TagSpecifications=[_tag_spec("subnet", name)]
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    instance_id = _launch(ec2, image_id, subnet_id, first_arn, name)
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), (
        f"the launched instance id has length {len(instance_id)} and is not i- plus 17 hex digits"
    )
    ec2.get_waiter("instance_running").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    before = _until(lambda: _associated(ec2, instance_id), lambda a: len(a) == 1, 120,
                    "one associated profile on the new instance")
    first_id, arn_seen = before[0]
    assert re.fullmatch(r"iip-assoc-[0-9a-f]{17}", first_id), (
        f"the launch association id has length {len(first_id)} and is not iip-assoc- plus 17 hex digits"
    )
    assert arn_seen == first_arn, (
        "the launch association's profile ARN is not the IAM ARN of the profile launched with"
    )

    refused = _refusal(
        lambda: ec2.replace_iam_instance_profile_association(AssociationId=first_id, IamInstanceProfile={"Name": absent})
    )
    assert refused == (
        "InvalidParameterValue",
        f"Value ({absent}) for parameter iamInstanceProfile.name is invalid. Invalid IAM Instance Profile name",
    ), f"replacing with a profile name IAM never issued answered {refused!r}"
    kept = _associated(ec2, instance_id)
    assert kept == [(first_id, first_arn)], (
        f"after the refused replace the instance's associations read {len(kept)} entr(ies), "
        f"same id and profile: {kept == before}"
    )

    swapped = ec2.replace_iam_instance_profile_association(
        AssociationId=first_id, IamInstanceProfile={"Name": f"{name}-two"}
    )["IamInstanceProfileAssociation"]
    second_id = swapped["AssociationId"]
    assert re.fullmatch(r"iip-assoc-[0-9a-f]{17}", second_id), (
        f"the replacement association id has length {len(second_id)} and is not iip-assoc- plus 17 hex digits"
    )
    assert second_id != first_id, "the replace kept the old association id instead of issuing a new one"
    after = _until(lambda: _associated(ec2, instance_id), lambda a: [i for i, _ in a] == [second_id], 120,
                   "the new association as the instance's only associated profile")
    assert after[0][1] == second_arn == iam.get_instance_profile(InstanceProfileName=f"{name}-two")[
        "InstanceProfile"
    ]["Arn"], "the instance's associated profile ARN is not the one IAM reports for the replacement profile"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
