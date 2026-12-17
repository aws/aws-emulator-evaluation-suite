"""iam-instance-profile-association-instance-id-filter-scopes-to-named-instances."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-instance-profile-association-instance-id-filter-scopes-to-named-instances"
GROUP = "filtering"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _settle(read, accept, purpose, cap_s=240.0, pause_s=2.0):
    """Re-read until ``accept`` holds and return that read; raise naming ``purpose`` on timeout."""
    stop = time.monotonic() + cap_s
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{purpose} not seen within {cap_s:.0f}s; last read {seen!r}")
        time.sleep(pause_s)


def _tolerate(undo, *absent_codes):
    """A teardown in which only the resource's own not-found codes count as done."""

    def go():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent_codes:
                raise

    return go


def _zone_for(ec2, instance_type):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [instance_type]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {instance_type}; offered in {sorted(offered)!r}"
    return zones[0]


def _network(ctx, ec2, label):
    """A VPC and one subnet of the check's own in a zone that offers the instance type."""
    labels = [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_tolerate(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.91.1.0/24", AvailabilityZone=_zone_for(ec2, _TYPE),
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_tolerate(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    return subnet_id


def _profile(ctx, iam, label):
    """An instance profile holding a role EC2 may assume; returns its name and ARN."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    iam.create_role(RoleName=label, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=label), "NoSuchEntity"))
    arn = iam.create_instance_profile(InstanceProfileName=label)["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_instance_profile(InstanceProfileName=label), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=label, RoleName=label)
    ctx.on_cleanup(_tolerate(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=label, RoleName=label),
        "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:instance-profile/{re.escape(label)}", arn), (
        f"instance profile ARN has an unexpected form: {arn!r}")
    return arn


def _terminate(ec2, ids):
    ec2.terminate_instances(InstanceIds=ids)
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=ids, WaiterConfig={"Delay": 2, "MaxAttempts": 300})


def _launch_pair(ctx, ec2, subnet_id, profile_name, label):
    """Two instances started with the profile; a fresh profile may take a moment to be usable."""
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"public parameter held {ami!r}, not an image id"
    request = dict(
        ImageId=ami, InstanceType=_TYPE, MinCount=2, MaxCount=2, SubnetId=subnet_id,
        IamInstanceProfile={"Name": profile_name},
        TagSpecifications=[{"ResourceType": "instance",
                            "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )
    for attempt in range(10):
        try:
            started = ec2.run_instances(**request)["Instances"]
            break
        except ClientError as err:
            if err.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ids = [i["InstanceId"] for i in started]
    ctx.on_cleanup(_tolerate(lambda x=tuple(ids): _terminate(ec2, list(x)), "InvalidInstanceID.NotFound"))
    for one in ids:
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", one), f"instance id has an unexpected shape: {one!r}"
    assert len(ids) == 2, f"asked for two instances, got {ids!r}"
    return ids


def _associations(ec2, instance_ids):
    """Every association the instance-id filter returns, followed across pages."""
    found = []
    token = None
    while True:
        page = ec2.describe_iam_instance_profile_associations(
            Filters=[{"Name": "instance-id", "Values": list(instance_ids)}],
            **({"NextToken": token} if token else {}),
        )
        found.extend(page["IamInstanceProfileAssociations"])
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The instance-id filter returns the associations of exactly the instances it names: one id
    gives that instance's alone, both ids give both, and a disassociated instance no longer lists as associated.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeIamInstanceProfileAssociations.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    label = ctx.unique_name("sim2real-ipfilter-")

    subnet_id = _network(ctx, ec2, label)
    profile_arn = _profile(ctx, iam, label)
    first, second = _launch_pair(ctx, ec2, subnet_id, label, label)

    def _live(ids):
        return [a for a in _associations(ec2, ids) if a["State"] == "associated"]

    both = _settle(lambda: _live([first, second]), lambda a: len(a) == 2, "both associations")
    assert {a["InstanceId"] for a in both} == {first, second}, (
        f"filter on both instances returned associations for {sorted(a['InstanceId'] for a in both)!r}")
    assert {a["IamInstanceProfile"]["Arn"] for a in both} == {profile_arn}, (
        f"associations name profiles {sorted({a['IamInstanceProfile']['Arn'] for a in both})!r}")

    for one in (first, second):
        scoped = _associations(ec2, [one])
        assert [a["InstanceId"] for a in scoped] == [one], (
            f"filter on one instance returned associations for {[a['InstanceId'] for a in scoped]!r}")

    dropped = next(a["AssociationId"] for a in both if a["InstanceId"] == first)
    assert re.fullmatch(r"iip-assoc-[0-9a-f]{8,17}", dropped), f"association id shape {dropped!r}"
    ec2.disassociate_iam_instance_profile(AssociationId=dropped)

    _settle(lambda: _live([first]), lambda a: a == [], "the first instance's association removed")
    kept = _live([first, second])
    assert [a["InstanceId"] for a in kept] == [second], (
        f"after disassociating one instance the filter on both returned {[a['InstanceId'] for a in kept]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
