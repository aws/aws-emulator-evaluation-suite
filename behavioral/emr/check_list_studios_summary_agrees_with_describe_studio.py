"""list-studios-summary-agrees-with-describe-studio."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-studios-summary-agrees-with-describe-studio"
GROUP = "studio"
SERVICES = ["emr"]

# The members StudioSummary shares with Studio, compared one by one.
_SHARED = ("StudioId", "Name", "VpcId", "Description", "Url", "AuthMode", "CreationTime")
_STUDIO_ID = re.compile(r"^es-[A-Za-z0-9]+$")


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
    """Remove every object the studio may have written, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _listed_summary(emr, studio_id: str) -> dict | None:
    """The ListStudios entry for ``studio_id`` across every page, or None."""
    kwargs: dict = {}
    for _ in range(50):
        page = emr.list_studios(**kwargs)
        for item in page.get("Studios", []):
            if item.get("StudioId") == studio_id:
                return item
        marker = page.get("Marker")
        if not marker:
            return None
        kwargs["Marker"] = marker
    raise AssertionError("ListStudios did not finish within 50 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For one studio, the ListStudios entry and DescribeStudio agree on every member they share,
    the access Url included, so a console listing and a direct read show the same studio.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_StudioSummary.html
    """
    emr = ctx.client("emr")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    net = ctx.network()
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-studio-").lower()[:63]
    create_args: dict = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    role = ctx.unique_name("sim2real-studio-svc-")[:64]
    policy = "studio-backup-bucket"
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
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role, policy), "NoSuchEntity"))
    assert re.match(r"^arn:aws[a-z-]*:iam::\d{12}:role/", role_arn), f"role ARN {role_arn!r}"
    partition = role_arn.split(":")[1]
    iam.put_role_policy(
        RoleName=role,
        PolicyName=policy,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                    "Resource": f"arn:{partition}:s3:::{bucket}/*",
                },
                {
                    "Effect": "Allow",
                    "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
                    "Resource": f"arn:{partition}:s3:::{bucket}",
                },
            ],
        }),
    )

    def _group(label: str) -> str:
        name = ctx.unique_name(f"sim2real-studio-{label}-")
        gid = ec2.create_security_group(
            GroupName=name,
            Description=f"sim2real studio {label}",
            VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
        )["GroupId"]
        ctx.on_cleanup(
            _teardown(lambda g=gid: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")
        )
        assert re.match(r"^sg-[0-9a-f]+$", gid), f"security group id {gid!r}"
        return gid

    workspace_sg = _group("ws")
    engine_sg = _group("engine")
    ec2.authorize_security_group_ingress(
        GroupId=engine_sg,
        IpPermissions=[{
            "IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
            "UserIdGroupPairs": [{"GroupId": workspace_sg}],
        }],
    )

    name = ctx.unique_name("sim2real-studio-")
    description = f"studio for {CHECK}"
    created = None
    last_err = None
    # A just-created service role can take a few seconds before EMR accepts it.
    for attempt in range(8):
        try:
            created = emr.create_studio(
                Name=name,
                Description=description,
                AuthMode="IAM",
                VpcId=net.vpc_id,
                SubnetIds=[net.subnet_ids[0]],
                ServiceRole=role_arn,
                WorkspaceSecurityGroupId=workspace_sg,
                EngineSecurityGroupId=engine_sg,
                DefaultS3Location=f"s3://{bucket}/studio/",
                Tags=tag,
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException":
                raise
            last_err = exc.response["Error"]
            time.sleep(min(2 ** attempt, 16))
    assert created is not None, f"CreateStudio was refused on every attempt: {last_err!r}"
    studio_id = created["StudioId"]
    ctx.on_cleanup(lambda sid=studio_id: _delete_studio_and_wait(emr, sid))
    assert _STUDIO_ID.match(studio_id), f"CreateStudio returned StudioId {studio_id!r}"
    url = created["Url"]
    assert url.startswith("https://") and studio_id.lower() in url.lower(), (
        f"CreateStudio Url {url!r} does not address studio {studio_id!r}"
    )

    studio = emr.describe_studio(StudioId=studio_id)["Studio"]
    assert studio["StudioId"] == studio_id and studio["Name"] == name, (
        f"DescribeStudio returned another studio: {studio.get('StudioId')!r}"
    )
    assert studio["Url"] == url, f"DescribeStudio Url {studio['Url']!r} != created {url!r}"
    assert studio["Description"] == description, f"Description {studio['Description']!r}"
    assert studio["VpcId"] == net.vpc_id, f"DescribeStudio VpcId {studio['VpcId']!r}"
    assert studio["AuthMode"] == "IAM", f"DescribeStudio AuthMode {studio['AuthMode']!r}"

    # A list read after the create converges; poll until the entry is there.
    deadline = time.monotonic() + 60
    summary = _listed_summary(emr, studio_id)
    while summary is None and time.monotonic() < deadline:
        time.sleep(2)
        summary = _listed_summary(emr, studio_id)
    assert summary is not None, f"studio {studio_id} never appeared in ListStudios"

    mismatched = {
        member: (summary.get(member), studio.get(member))
        for member in _SHARED
        if summary.get(member) != studio.get(member)
    }
    assert not mismatched, f"ListStudios and DescribeStudio disagree (list, describe): {mismatched!r}"
    missing = [member for member in _SHARED if member not in summary]
    assert not missing, f"the ListStudios entry omits {missing!r}: {sorted(summary)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
