"""replace-iam-profile-on-stopped-instance-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-iam-profile-on-stopped-instance-rejected"
GROUP = "instance-profile"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _refused(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the replace was expected to be refused but answered {answer!r}")


def _teardown(undo, *not_found):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _wait(read, done, what, budget_s):
    """Poll ``read`` until ``done`` holds on its answer; raise naming ``what`` when it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _instance_state(ec2, instance_id):
    """The instance's state name, or None while DescribeInstances does not show the new id yet."""
    try:
        found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return None
    return found[0]["Instances"][0]["State"]["Name"] if found else None


def _live_associations(ec2, instance_id):
    """``(association id, profile ARN, state)`` of each association of the instance still live."""
    pairs = []
    for page in ec2.get_paginator("describe_iam_instance_profile_associations").paginate(
        Filters=[{"Name": "instance-id", "Values": [instance_id]}]
    ):
        pairs += [(a["AssociationId"], a["IamInstanceProfile"]["Arn"], a["State"])
                  for a in page["IamInstanceProfileAssociations"]
                  if a["State"] != "disassociated"]
    return pairs


def _terminate_and_wait(ec2, instance_id):
    """Terminate the instance and wait until it is terminated, so its network and profiles can go."""
    # A just-launched id can read as not found for a few seconds; it still has to be terminated.
    for attempt in range(10):
        try:
            ec2.terminate_instances(InstanceIds=[instance_id])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    _wait(lambda: _instance_state(ec2, instance_id), lambda s: s == "terminated",
          "instance terminated", 600)


def _profile(ctx, iam, name, marker):
    """Create a role and an instance profile of the same name holding it; returns the profile ARN."""
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                    Tags=[{"Key": "sim2real", "Value": marker}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    arn = iam.create_instance_profile(
        InstanceProfileName=name, Tags=[{"Key": "sim2real", "Value": marker}],
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=name),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=name, RoleName=name),
        "NoSuchEntity",
    ))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:instance-profile/{re.escape(name)}", arn), (
        f"instance profile ARN is {arn!r}"
    )
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Replacing the instance profile of a stopped instance is refused and leaves the association
    as it was; once the instance runs again the same replace moves it to the new profile.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/attach-iam-role.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("sim2real-iipstop-")
    tag = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]

    first, second = f"{marker}-a", f"{marker}-b"
    first_arn = _profile(ctx, iam, first, marker)
    second_arn = _profile(ctx, iam, second, marker)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.78.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned {vpc_id!r}, expected a vpc- id"
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.78.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"CreateSubnet returned {subnet_id!r}, expected a subnet- id"

    image_id = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert image_id.startswith("ami-"), f"the public AMI parameter holds {image_id!r}"

    # A new instance profile can take a few seconds before RunInstances accepts it.
    instance_id = None
    for attempt in range(10):
        try:
            instance_id = ec2.run_instances(
                ImageId=image_id, InstanceType=_TYPE, MinCount=1, MaxCount=1,
                SubnetId=subnet_id, IamInstanceProfile={"Arn": first_arn},
                TagSpecifications=[{"ResourceType": "instance", "Tags": tag},
                                   {"ResourceType": "volume", "Tags": tag}],
            )["Instances"][0]["InstanceId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(lambda iid=instance_id: _terminate_and_wait(ec2, iid))
    assert instance_id.startswith("i-"), f"RunInstances returned {instance_id!r}"

    _wait(lambda: _instance_state(ec2, instance_id), lambda s: s == "running",
          "instance running", 600)
    held = _wait(lambda: _live_associations(ec2, instance_id),
                 lambda a: len(a) == 1 and a[0][2] == "associated",
                 "the launch profile associated", 300)
    association_id, profile_arn, _ = held[0]
    assert association_id.startswith("iip-assoc-"), f"association id is {association_id!r}"
    assert profile_arn == first_arn, f"launch association names {profile_arn!r}, expected {first_arn!r}"

    ec2.stop_instances(InstanceIds=[instance_id])
    _wait(lambda: _instance_state(ec2, instance_id), lambda s: s == "stopped",
          "instance stopped", 600)

    got = _refused(lambda: ec2.replace_iam_instance_profile_association(
        AssociationId=association_id, IamInstanceProfile={"Arn": second_arn},
    ))
    want = ("IncorrectState", f"The association {association_id} is not the active association")
    assert got == want, f"replace on a stopped instance answered {got!r}, expected {want!r}"

    kept = _live_associations(ec2, instance_id)
    assert kept == [(association_id, first_arn, "associated")], (
        f"after the refused replace the instance holds {kept!r}; expected the launch association"
    )

    ec2.start_instances(InstanceIds=[instance_id])
    _wait(lambda: _instance_state(ec2, instance_id), lambda s: s == "running",
          "instance running again", 600)
    moved = ec2.replace_iam_instance_profile_association(
        AssociationId=association_id, IamInstanceProfile={"Arn": second_arn},
    )["IamInstanceProfileAssociation"]
    new_id = moved["AssociationId"]
    assert new_id.startswith("iip-assoc-") and new_id != association_id, (
        f"replace on a running instance returned association {new_id!r}"
    )
    assert moved["State"] in ("associating", "associated"), f"replace answered {moved['State']!r}"
    now = _wait(lambda: _live_associations(ec2, instance_id),
                lambda a: a == [(new_id, second_arn, "associated")],
                "the replacement profile associated alone", 300)
    assert now == [(new_id, second_arn, "associated")], f"instance holds {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
