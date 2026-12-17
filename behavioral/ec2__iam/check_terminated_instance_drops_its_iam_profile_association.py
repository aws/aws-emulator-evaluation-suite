"""terminated-instance-drops-its-iam-profile-association."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "terminated-instance-drops-its-iam-profile-association"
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


def _associations(ec2, instance_id: str) -> list:
    """Every association, in any state, the instance-id filter returns for ``instance_id``."""
    pages = ec2.get_paginator("describe_iam_instance_profile_associations").paginate(
        Filters=[{"Name": "instance-id", "Values": [instance_id]}]
    )
    return [
        (a["AssociationId"], a["IamInstanceProfile"]["Arn"], a["State"])
        for page in pages
        for a in page["IamInstanceProfileAssociations"]
    ]


@tags("axis:rejection","cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The instance-id filter of DescribeIamInstanceProfileAssociations lists a running instance's
    profile, and once the instance is terminated the filter and the association id find nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/attach-iam-role.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-ipterm")
    profile_arn = _profile(ctx, iam, name)

    image_id = _latest_al2023(ec2)
    zone = _zone_for(ec2)
    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=[_tag_spec("vpc", name)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.73.2.0/24", AvailabilityZone=zone, TagSpecifications=[_tag_spec("subnet", name)]
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))

    instance_id = _launch(ec2, image_id, subnet_id, profile_arn, name)
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id), "InvalidInstanceID.NotFound"))
    ec2.get_waiter("instance_running").wait(InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    live = _until(lambda: _associations(ec2, instance_id), lambda a: [s for _, _, s in a] == ["associated"], 120,
                  "one associated profile listed under the instance-id filter")
    association_id = live[0][0]
    arn_seen = live[0][1]
    assert re.fullmatch(r"iip-assoc-[0-9a-f]{17}", association_id), (
        f"the association id has length {len(association_id)} and is not iip-assoc- plus 17 hex digits"
    )
    assert arn_seen == profile_arn == iam.get_instance_profile(InstanceProfileName=name)["InstanceProfile"]["Arn"], (
        "the filtered association's profile ARN is not the ARN IAM reports for the launch profile"
    )
    by_id = ec2.describe_iam_instance_profile_associations(AssociationIds=[association_id])[
        "IamInstanceProfileAssociations"
    ]
    assert [(a["InstanceId"], a["State"]) for a in by_id] == [(instance_id, "associated")], (
        f"reading the association by its id returned {len(by_id)} entr(ies) in states "
        f"{[a.get('State') for a in by_id]!r}"
    )

    _terminate(ec2, instance_id)
    gone = _until(lambda: _associations(ec2, instance_id), lambda a: a == [], 300,
                  "no association listed for the terminated instance")
    assert gone == [], f"the terminated instance still lists {len(gone)} association(s)"
    code, message = _refusal(
        lambda: ec2.describe_iam_instance_profile_associations(AssociationIds=[association_id])
    )
    assert code == "InvalidAssociationID.NotFound", f"reading the association by id answered {code!r}"
    assert message == f"An invalid association-id of '{association_id}' was given", (
        f"the not-found refusal carried the message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
