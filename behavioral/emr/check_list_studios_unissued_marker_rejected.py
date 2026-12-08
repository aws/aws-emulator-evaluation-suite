"""list-studios-unissued-marker-rejected."""
from __future__ import annotations

import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-studios-unissued-marker-rejected"
GROUP = "pagination"
SERVICES = ["emr"]

_VPC_CIDR = "10.71.0.0/16"
# An opaque token shaped like a paging marker that no ListStudios call returned.
_UNISSUED = "c2ltMnJlYWwtc3R1ZGlvLW1hcmtlci1uZXZlcg=="
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(fn):
    """(Error.Code, HTTP status, Error.Message, modeled ErrorCode) of what ``fn`` raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message", ""),
            exc.response.get("ErrorCode"),
        )
    raise AssertionError(f"an unissued Marker was accepted; the call returned {result!r}")


def _quiet(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


def _bucket(ctx, s3):
    """The studio's default S3 location, emptied and deleted after the studio is gone."""
    name = ctx.unique_name("sim2real-emr-studio-page-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drop():
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=name, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_quiet(drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _TAG})
    return name


def _network(ctx, ec2):
    """A VPC with one subnet and the studio's two security groups, all tagged at create."""
    def spec(kind):
        return [{"ResourceType": kind, "Tags": _TAG}]

    vpc = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_quiet(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
        if z["State"] == "available"
    )
    assert zones, f"no available zone in {ctx.region}"
    first_block = str(next(ipaddress.ip_network(_VPC_CIDR).subnets(new_prefix=24)))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock=first_block, AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_quiet(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    groups = {}
    for role in ("engine", "workspace"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-emr-studio-{role}-"),
            Description=f"EMR Studio {role} group", VpcId=vpc,
            TagSpecifications=spec("security-group"),
        )["GroupId"]
        ctx.on_cleanup(_quiet(lambda g=gid: ec2.delete_security_group(GroupId=g),
                              "InvalidGroup.NotFound"))
        groups[role] = gid
    return vpc, subnet, groups


def _service_role(ctx, iam, bucket):
    """The studio service role, trusted by EMR, with an inline policy for its own bucket."""
    name = ctx.unique_name("sim2real-emr-studio-svc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:CreateNetworkInterface", "ec2:CreateNetworkInterfacePermission",
            "ec2:DeleteNetworkInterface", "ec2:DescribeNetworkInterfaces",
            "ec2:DescribeSubnets", "ec2:DescribeVpcs", "ec2:DescribeSecurityGroups",
            "elasticmapreduce:DescribeCluster", "elasticmapreduce:ListInstances"]},
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:DeleteObject",
                    "s3:GetEncryptionConfiguration"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="studio-access", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_quiet(lambda: iam.delete_role_policy(RoleName=name, PolicyName="studio-access"),
                          "NoSuchEntity"))
    return arn


def _create_studio(emr, **params):
    """CreateStudio, retrying only while EMR cannot yet assume the seconds-old service role."""
    for attempt in range(10):
        try:
            return emr.create_studio(**params)
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if (exc.response["Error"]["Code"] != "InvalidRequestException"
                    or "does not have permissions to assume role" not in message):
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 20))  # IAM propagation exposes no condition to poll
    raise AssertionError("unreachable")


def _studio_ids(emr):
    """Every StudioId a Marker-following ListStudios walk yields, with repeats kept."""
    ids, marker = [], None
    for _ in range(100):
        page = emr.list_studios(**({"Marker": marker} if marker else {}))
        ids.extend(s["StudioId"] for s in page["Studios"])
        marker = page.get("Marker")
        if not marker:
            return ids
    raise AssertionError("ListStudios kept returning a Marker after 100 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStudios refuses a Marker no call issued, while the same call without a Marker succeeds
    and lists the caller's studio exactly once, before and after the refusal.

    ListStudios takes no page size, so one studio never yields an issued Marker to contrast.
    """
    emr = ctx.client("emr")
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    vpc, subnet, groups = _network(ctx, ctx.client("ec2"))
    role_arn = _service_role(ctx, ctx.client("iam"), bucket)

    studio_name = ctx.unique_name("sim2real-emr-studio-page-")
    created = _create_studio(
        emr, Name=studio_name, AuthMode="IAM", VpcId=vpc, SubnetIds=[subnet],
        ServiceRole=role_arn, WorkspaceSecurityGroupId=groups["workspace"],
        EngineSecurityGroupId=groups["engine"], DefaultS3Location=f"s3://{bucket}/studio/",
        Tags=_TAG,
    )
    studio_id = created["StudioId"]
    ctx.on_cleanup(lambda: _drop_studio(emr, studio_id))
    assert studio_id.startswith("es-"), f"StudioId {studio_id!r} lacks the es- prefix"

    before = _studio_ids(emr)
    assert before.count(studio_id) == 1, (
        f"the walk listed the created studio {before.count(studio_id)} times, expected once"
    )

    got = _refusal(lambda: emr.list_studios(Marker=_UNISSUED))
    assert got == ("ValidationException", 400, f"Marker '{_UNISSUED}' is not valid.", None), (
        f"an unissued Marker drew {got!r}"
    )

    after = _studio_ids(emr)
    assert after.count(studio_id) == 1, (
        f"after the refused page the walk listed the studio {after.count(studio_id)} times"
    )
    described = emr.describe_studio(StudioId=studio_id)["Studio"]
    assert described["Name"] == studio_name, f"the studio is now named {described['Name']!r}"


def _drop_studio(emr, studio_id):
    """Delete the studio; an unknown studio is refused with 'Studio does not exist.'"""
    try:
        emr.delete_studio(StudioId=studio_id)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "InvalidRequestException"
                and err.get("Message", "").startswith("Studio does not exist.")):
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
