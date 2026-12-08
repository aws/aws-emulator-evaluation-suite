"""create-studio-without-bucket-encryption-read-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-without-bucket-encryption-read-rejected"
GROUP = "studio"
SERVICES = ["emr"]

_POLICY = "studio-default-location"
_REQUEST_ID = re.compile(r"Request ID: [0-9a-fA-F-]+;")
_PROPAGATING = (
    "This entity does not have permissions to assume role",
    "The AWS Access Key Id you provided does not exist in our records",
)
_DENIED = (
    "'ServiceRole' does not have permission to access the 'S3 Location' or associated KMS "
    "key(s). Review the policies for the service role and the resource policies for the S3 "
    "location and KMS key(s) to ensure that permission is granted. (Service: AWSEditors; "
    "Status Code: 400; Error Code: InvalidRequestException; Request ID: <id>; Proxy: null)"
)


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
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected CreateStudio to be refused, but it succeeded: {result!r}")


def _policy(partition: str, bucket: str, bucket_actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                "Resource": f"arn:{partition}:s3:::{bucket}/*",
            },
            {
                "Effect": "Allow",
                "Action": bucket_actions,
                "Resource": f"arn:{partition}:s3:::{bucket}",
            },
        ],
    })


def _delete_studio_and_wait(emr, studio_id: str) -> None:
    """Delete the studio, then read until DescribeStudio no longer finds it."""
    try:
        emr.delete_studio(StudioId=studio_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRequestException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvalidRequestException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"studio {studio_id} still describes 120 s after DeleteStudio")
        time.sleep(2)


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=_POLICY)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _studio_names(emr) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    for _ in range(50):
        page = emr.list_studios(**kwargs)
        names.update(s.get("Name", "") for s in page.get("Studios", []))
        marker = page.get("Marker")
        if not marker:
            return names
        kwargs["Marker"] = marker
    raise AssertionError("ListStudios did not finish within 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStudio refuses a service role that cannot read the default S3 location's
    encryption configuration, creates no studio, and accepts the same call once it can.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-service-role.html
    """
    emr = ctx.client("emr")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    net = ctx.network()
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-studio-neg-").lower()[:63]
    bucket_args: dict = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        bucket_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**bucket_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    role = ctx.unique_name("sim2real-studio-neg-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    assert re.match(r"^arn:aws[a-z-]*:iam::\d{12}:role/", role_arn), f"role ARN {role_arn!r}"
    partition = role_arn.split(":")[1]
    # The one thing broken: the bucket statement grants ListBucket but not GetEncryptionConfiguration.
    iam.put_role_policy(
        RoleName=role, PolicyName=_POLICY,
        PolicyDocument=_policy(partition, bucket, ["s3:ListBucket"]),
    )

    groups = []
    for label in ("ws", "engine"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-studio-neg-{label}-"),
            Description=f"sim2real studio {label}",
            VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
        )["GroupId"]
        ctx.on_cleanup(
            _teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")
        )
        assert re.match(r"^sg-[0-9a-f]+$", gid), f"security group id {gid!r}"
        groups.append(gid)
    workspace_sg, engine_sg = groups
    ec2.authorize_security_group_ingress(
        GroupId=engine_sg,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
            "UserIdGroupPairs": [{"GroupId": workspace_sg}],
        }],
    )

    name = ctx.unique_name("sim2real-studio-neg-")
    request = {
        "Name": name,
        "AuthMode": "IAM",
        "VpcId": net.vpc_id,
        "SubnetIds": [net.subnet_ids[0]],
        "ServiceRole": role_arn,
        "WorkspaceSecurityGroupId": workspace_sg,
        "EngineSecurityGroupId": engine_sg,
        "DefaultS3Location": f"s3://{bucket}/studio/",
        "Tags": tag,
    }

    # A just-created role is first refused while IAM propagates it; wait that out, then grade.
    for attempt in range(8):
        code, message = _refusal(lambda: emr.create_studio(**request))
        if not message.startswith(_PROPAGATING):
            break
        time.sleep(min(2 ** attempt, 16))
    assert (code, _REQUEST_ID.sub("Request ID: <id>;", message)) == (
        "InvalidRequestException", _DENIED
    ), f"CreateStudio with a role lacking s3:GetEncryptionConfiguration gave {(code, message)!r}"
    assert name not in _studio_names(emr), f"a refused CreateStudio left studio {name!r} behind"

    # Restore the missing action; the identical call is accepted once the policy takes effect.
    iam.put_role_policy(
        RoleName=role, PolicyName=_POLICY,
        PolicyDocument=_policy(partition, bucket, ["s3:ListBucket", "s3:GetEncryptionConfiguration"]),
    )
    created = None
    last = None
    for attempt in range(8):
        try:
            created = emr.create_studio(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            last = exc.response["Error"]
            time.sleep(min(2 ** attempt, 16))
    assert created is not None, f"CreateStudio stayed refused after the restore: {last!r}"
    studio_id = created["StudioId"]
    ctx.on_cleanup(lambda sid=studio_id: _delete_studio_and_wait(emr, sid))
    assert re.match(r"^es-[A-Za-z0-9]+$", studio_id), f"CreateStudio StudioId {studio_id!r}"

    described = emr.describe_studio(StudioId=studio_id)["Studio"]
    assert described["Name"] == name and described["ServiceRole"] == role_arn, (
        f"DescribeStudio after the restore returned {described.get('Name')!r}"
    )
    assert described["DefaultS3Location"].rstrip("/") == f"s3://{bucket}/studio", (
        f"DefaultS3Location {described['DefaultS3Location']!r}"
    )

    # The absence read above means something only if ListStudios does list this check's studio.
    left = ctx.time_left()
    deadline = time.monotonic() + (min(120.0, left - 30) if left is not None else 120.0)
    while name not in _studio_names(emr):
        if time.monotonic() > deadline:
            raise AssertionError(f"ListStudios never listed the accepted studio {name!r}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
