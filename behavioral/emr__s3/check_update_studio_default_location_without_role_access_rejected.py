"""update-studio-default-location-without-role-access-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-studio-default-location-without-role-access-rejected"
GROUP = "studio-storage"
SERVICES = ["emr", "s3"]

_INLINE = "studio-backup-bucket"
_SECOND_INLINE = "studio-second-bucket"
_REQ_ID = re.compile(r"Request ID: [0-9a-fA-F-]+;")
# EMR answers these while a role made moments ago, or its inline policy, has not reached it yet.
_ROLE_NOT_READY = (
    "This entity does not have permissions to assume role",
    "The AWS Access Key Id you provided does not exist in our records",
    "'ServiceRole' does not have permission to access the 'S3 Location'",
)
_EXPECTED = (
    "'ServiceRole' does not have permission to access the 'S3 Location' or associated KMS key(s). "
    "Review the policies for the service role and the resource policies for the S3 location and "
    "KMS key(s) to ensure that permission is granted. (Service: AWSEditors; Status Code: 400; "
    "Error Code: InvalidRequestException; Request ID: <id>; Proxy: null)"
)


def _teardown(undo, *gone: str):
    """Cleanup that runs ``undo()`` and re-raises anything but the resource's not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _attempt(fn):
    """``(code, message, None)`` for a refused call, ``(None, None, result)`` for an accepted one."""
    try:
        return None, None, fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", ""), None


def _create_past_role_propagation(emr, request: dict):
    """CreateStudio, re-sent only while EMR still reports the new role as unusable."""
    outcome = _attempt(lambda: emr.create_studio(**request))
    for step in range(8):
        code, message, _ = outcome
        if code is None or not message.startswith(_ROLE_NOT_READY):
            return outcome
        time.sleep(min(2 ** step, 16))
        outcome = _attempt(lambda: emr.create_studio(**request))
    return outcome


def _remove_studio(emr, studio_id: str) -> None:
    """DeleteStudio, then read until DescribeStudio reports the studio missing."""
    try:
        emr.delete_studio(StudioId=studio_id)
    except ClientError as exc:
        if not exc.response["Error"].get("Message", "").startswith("Studio does not exist"):
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"].get("Message", "").startswith("Studio does not exist"):
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"studio {studio_id} still described 120 s after DeleteStudio")
        time.sleep(2)


def _drain_and_drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objects = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objects:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    for policy in (_SECOND_INLINE, _INLINE):
        try:
            iam.delete_role_policy(RoleName=role, PolicyName=policy)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    iam.delete_role(RoleName=role)


def _vpc(ctx, ec2, cidr: str, labels: list) -> str:
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    return vpc_id


def _security_group(ctx, ec2, vpc_id: str, role: str, labels: list) -> str:
    gid = ec2.create_security_group(
        GroupName=ctx.unique_name(f"sim2real-xsvc-{role}-"),
        Description=f"sim2real studio {role} group",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound"))
    return gid


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStudio refuses a DefaultS3Location in a bucket the service role has no permission on and
    keeps the old location; after the role is granted that bucket, the identical update is stored.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-service-role.html
    """
    emr = ctx.client("emr")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, f"no available zone in {ctx.region}"
    vpc_id = _vpc(ctx, ec2, "10.77.0.0/16", labels)
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.77.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
    workspace_sg = _security_group(ctx, ec2, vpc_id, "workspace", labels)
    engine_sg = _security_group(ctx, ec2, vpc_id, "engine", labels)

    # S3 refuses a LocationConstraint naming us-east-1, the one Region that takes none.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    buckets = []
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real-xsvc-studio-{label}-").lower()[:63]
        s3.create_bucket(Bucket=name, **where)
        ctx.on_cleanup(_teardown(lambda b=name: _drain_and_drop_bucket(s3, b), "NoSuchBucket"))
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": labels})
        buckets.append(name)
    bucket, second = buckets

    role = ctx.unique_name("sim2real-xsvc-studio-move-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow",
                           "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=labels,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    # The one thing missing: the role may use the first bucket but holds no permission on the second.
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_INLINE,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
                 "Resource": f"arn:{partition}:s3:::{bucket}"},
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                 "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            ],
        }),
    )

    code, message, created = _create_past_role_propagation(emr, {
        "Name": ctx.unique_name("sim2real-xsvc-studio-move-"),
        "AuthMode": "IAM",
        "VpcId": vpc_id,
        "SubnetIds": [subnet_id],
        "ServiceRole": role_arn,
        "WorkspaceSecurityGroupId": workspace_sg,
        "EngineSecurityGroupId": engine_sg,
        "DefaultS3Location": f"s3://{bucket}/studio/",
        "Tags": labels,
    })
    if created is not None:
        ctx.on_cleanup(lambda sid=created["StudioId"]: _remove_studio(emr, sid))
    assert created is not None, f"CreateStudio of the base studio was refused with {(code, message)!r}"
    studio_id = created["StudioId"]
    target = f"s3://{second}/moved/"
    code, message, updated = _attempt(
        lambda: emr.update_studio(StudioId=studio_id, DefaultS3Location=target)
    )
    assert updated is None, f"UpdateStudio accepted a location its role cannot use: {updated!r}"
    assert (code, _REQ_ID.sub("Request ID: <id>;", message)) == ("InvalidRequestException", _EXPECTED), (
        f"UpdateStudio to a bucket the role cannot use was refused with {(code, message)!r}"
    )
    kept = emr.describe_studio(StudioId=studio_id)["Studio"].get("DefaultS3Location", "")
    assert kept.rstrip("/") == f"s3://{bucket}/studio", (
        f"the refused update changed DefaultS3Location to {kept!r}"
    )

    # Restore: grant the role the second bucket, then the identical update is accepted.
    iam.put_role_policy(
        RoleName=role,
        PolicyName=_SECOND_INLINE,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
                 "Resource": f"arn:{partition}:s3:::{second}"},
                {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                 "Resource": f"arn:{partition}:s3:::{second}/*"},
            ],
        }),
    )
    outcome = _attempt(lambda: emr.update_studio(StudioId=studio_id, DefaultS3Location=target))
    for step in range(8):
        # The new grant reaches EMR after a propagation delay; only the same refusal is re-sent.
        if outcome[2] is not None or _REQ_ID.sub("Request ID: <id>;", outcome[1]) != _EXPECTED:
            break
        time.sleep(min(2 ** step, 16))
        outcome = _attempt(lambda: emr.update_studio(StudioId=studio_id, DefaultS3Location=target))
    code, message, updated = outcome
    assert updated is not None, f"UpdateStudio stayed refused after the grant: {(code, message)!r}"
    deadline = time.monotonic() + 120
    while True:
        studio = emr.describe_studio(StudioId=studio_id)["Studio"]
        if studio.get("DefaultS3Location", "").rstrip("/") == target.rstrip("/"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"DescribeStudio DefaultS3Location stayed {studio.get('DefaultS3Location')!r} after the update"
            )
        time.sleep(2)
    assert (studio.get("StudioId"), studio.get("ServiceRole")) == (studio_id, role_arn), (
        "DescribeStudio after the location update names another studio or role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
