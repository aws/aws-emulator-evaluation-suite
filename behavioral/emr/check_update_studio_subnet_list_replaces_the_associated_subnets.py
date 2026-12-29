"""update-studio-subnet-list-replaces-the-associated-subnets."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-studio-subnet-list-replaces-the-associated-subnets"
GROUP = "studios"
SERVICES = ["emr"]

_TAG = {"Key": "sim2real", "Value": "update-studio-subnet-list-replaces-the-associated-subnets"}
_NET_CIDR = "10.71.0.0/16"
_SUBNET_CIDRS = ["10.71.1.0/24", "10.71.2.0/24"]

# Studio's refusal while the caller's access key is not yet known to its backend.
_UNSEEN_KEY = "The AWS Access Key Id you provided does not exist in our records."

# The refusals CreateStudio returns while a new role, its inline policy or the caller's key is
# not yet visible to the Studio backend.
_PROPAGATION_HINTS = (
    _UNSEEN_KEY,
    "does not have permissions to assume role",
    "'ServiceRole' does not have permission to access the 'S3 Location'",
)

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_gone(ec2, op, **ident):
    """Delete a network resource, waiting out DependencyViolation with a bounded backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            getattr(ec2, op)(**ident)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _new_vpc(ec2, tag_spec):
    """CreateVpc, waiting with a bounded backoff while the Region's VPC quota is held by others."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ec2.create_vpc(CidrBlock=_NET_CIDR, TagSpecifications=tag_spec)["Vpc"]["VpcId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "VpcLimitExceeded" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    raise AssertionError("CreateVpc retries ended without a VPC")


def _network(ctx, ec2):
    """One tagged VPC with two subnets in distinct zones, and the studio's two security groups."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [_TAG]}]  # noqa: E731
    vpc = _new_vpc(ec2, spec("vpc"))
    ctx.on_cleanup(_teardown(lambda: _until_gone(ec2, "delete_vpc", VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                     {"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"the region offers fewer than two available zones: {zones!r}"
    subnets = []
    for i, cidr in enumerate(_SUBNET_CIDRS):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=cidr, AvailabilityZone=zones[i % len(zones)],
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sid: _until_gone(ec2, "delete_subnet", SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    groups = []
    for role in ("workspace", "engine"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-studio-{role}-"),
            Description=f"studio {role} group",
            VpcId=vpc,
            TagSpecifications=spec("security-group"),
        )["GroupId"]
        ctx.on_cleanup(_teardown(lambda g=gid: _until_gone(ec2, "delete_security_group", GroupId=g),
                                 "InvalidGroup.NotFound"))
        groups.append(gid)
    return vpc, subnets, groups[0], groups[1]


def _bucket(ctx, s3):
    """An empty bucket for the studio's default S3 location."""
    name = ctx.unique_name("sim2real-studio-files-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _empty_and_delete(s3, name):
    """Delete every object CreateStudio's access probe left, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            failed = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
            if failed:
                raise AssertionError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]!r}")
    s3.delete_bucket(Bucket=name)


def _service_role(ctx, iam, bucket):
    """A Studio service role with an inline policy scoped to the studio's bucket."""
    name = ctx.unique_name("sim2real-studio-svc-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="studio-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow",
                 "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                            "s3:GetEncryptionConfiguration"],
                 "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
                {"Effect": "Allow",
                 "Action": ["ec2:DescribeSubnets", "ec2:DescribeVpcs",
                            "ec2:DescribeSecurityGroups", "ec2:DescribeNetworkInterfaces"],
                 "Resource": "*"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="studio-access"), "NoSuchEntity"))
    return arn


def _create_studio(ctx, emr, *, vpc, subnets, workspace_sg, engine_sg, role_arn, bucket):
    """CreateStudio, retrying only the refusals of a role, policy or key not yet visible."""
    name = ctx.unique_name("sim2real-studio-")
    delay = 2.0
    for attempt in range(10):
        try:
            sid = emr.create_studio(
                Name=name, AuthMode="IAM", VpcId=vpc, SubnetIds=subnets, ServiceRole=role_arn,
                WorkspaceSecurityGroupId=workspace_sg, EngineSecurityGroupId=engine_sg,
                DefaultS3Location=f"s3://{bucket}/workspaces/", Tags=[_TAG],
            )["StudioId"]
            break
        except ClientError as exc:
            msg = exc.response.get("Error", {}).get("Message", "")
            if not any(hint in msg for hint in _PROPAGATION_HINTS) or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    ctx.on_cleanup(_teardown(lambda: _delete_studio(emr, sid), "ResourceNotFoundException"))
    return sid


def _delete_studio(emr, studio_id):
    """DeleteStudio, then wait until DescribeStudio no longer finds it."""
    emr.delete_studio(StudioId=studio_id)
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"studio {studio_id!r} still described 120 s after DeleteStudio")


def _update(emr, **kwargs):
    """UpdateStudio, retrying only the refusal Studio gives while it cannot see the caller's key."""
    delay = 2.0
    for attempt in range(6):
        try:
            return emr.update_studio(**kwargs)
        except ClientError as exc:
            msg = exc.response.get("Error", {}).get("Message", "")
            if _UNSEEN_KEY not in msg or attempt == 5:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _subnets_until(emr, studio_id, want, budget_s=60.0):
    """The studio's subnet set, polled until it equals ``want`` or the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = set(emr.describe_studio(StudioId=studio_id)["Studio"]["SubnetIds"])
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateStudio's SubnetIds is the studio's whole subnet set: a list adds the subnets it names
    and drops the associated ones it leaves out, as DescribeStudio shows after each update.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_UpdateStudio.html
    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-manage-studio.html
    """
    emr = ctx.client("emr")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    vpc, (first, second), workspace_sg, engine_sg = _network(ctx, ec2)
    studio = _create_studio(ctx, emr, vpc=vpc, subnets=[first], workspace_sg=workspace_sg,
                            engine_sg=engine_sg, role_arn=role_arn, bucket=bucket)

    _update(emr, StudioId=studio, SubnetIds=[second, first])
    both = _subnets_until(emr, studio, {first, second})
    assert both == {first, second}, (
        f"listing the associated subnet and a new one must associate both, got {both!r}"
    )

    _update(emr, StudioId=studio, SubnetIds=[second])
    only_second = _subnets_until(emr, studio, {second})
    assert only_second == {second}, (
        f"a list without the first subnet must leave only the second, got {only_second!r}"
    )

    _update(emr, StudioId=studio, Description="subnets unchanged")
    deadline = time.monotonic() + 60
    while True:
        described = emr.describe_studio(StudioId=studio)["Studio"]
        if described.get("Description") == "subnets unchanged" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert described.get("Description") == "subnets unchanged", (
        f"the Description update must apply, got {described.get('Description')!r}"
    )
    assert set(described["SubnetIds"]) == {second}, (
        f"an update without SubnetIds must keep the subnets as they are, got "
        f"{described['SubnetIds']!r}"
    )
    assert described["VpcId"] == vpc, f"subnet updates must keep the studio's VPC, got {described['VpcId']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
