"""studio-idp-relay-state-name-past-model-bound-is-stored."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'studio-idp-relay-state-name-past-model-bound-is-stored'
GROUP = 'studio'
SERVICES = ['emr']

_TAG = [{"Key": "sim2real", "Value": "studio-relay-state-bound"}]
_IDP_URL = "https://example.com/saml/login"
_STUDIO_ID = re.compile(r"^es-[A-Z0-9]{10,40}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, default: float = 600.0) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _not_found(exc: ClientError) -> bool:
    """True only for EMR's refusal naming a studio that does not exist."""
    err = exc.response["Error"]
    return (err["Code"] == "InvalidRequestException"
            and err.get("Message", "").startswith("Studio does not exist."))


def _studio_gone(emr, studio_id: str, budget_s: float) -> None:
    """Delete the studio, then poll until DescribeStudio no longer finds it."""
    try:
        emr.delete_studio(StudioId=studio_id)
    except ClientError as exc:
        if not _not_found(exc):
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if _not_found(exc):
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"studio still described {budget_s:.0f}s after its delete")
        time.sleep(2)


def _delete_groups(ec2, engine_sg: str, workspace_sg: str) -> None:
    """The engine group holds a rule naming the workspace group, so it goes first."""
    for group in (engine_sg, workspace_sg):
        _teardown(lambda g=group: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")()


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _create_studio(ctx, emr, **kwargs):
    """CreateStudio, retried while the new service role is not yet assumable (IAM propagation)."""
    for attempt in range(10):
        try:
            return emr.create_studio(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message", "")
            propagating = err["Code"] == "InvalidRequestException" and (
                "does not have permissions to assume role" in message
                or "does not have permission to access the 'S3 Location'" in message
                or "The AWS Access Key Id you provided does not exist" in message)
            if not propagating or attempt == 9 or _left(ctx) < 120:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateStudio keeps an IdpRelayStateParameterName of 256 characters and one of 257, past the
    documented 256 bound, exactly as sent: each studio reads back its own name and lists.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_CreateStudio.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    emr = ctx.client("emr")

    net = ctx.network()
    vpc_id = net.vpc_id
    subnet_id = net.subnet_ids[0]

    sg_spec = [{"ResourceType": "security-group", "Tags": _TAG}]
    engine_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-emr-eng-"), Description="studio engine",
        VpcId=vpc_id, TagSpecifications=sg_spec)["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=engine_sg),
                             "InvalidGroup.NotFound"))
    workspace_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-emr-ws-"), Description="studio workspace",
        VpcId=vpc_id, TagSpecifications=sg_spec)["GroupId"]
    ctx.on_cleanup(lambda: _delete_groups(ec2, engine_sg, workspace_sg))
    ec2.authorize_security_group_ingress(GroupId=engine_sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
         "UserIdGroupPairs": [{"GroupId": workspace_sg}]}])

    bucket = ctx.unique_name("sim2real-behav-emr-studio-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})

    role = ctx.unique_name("sim2real-behav-emr-studio-svc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAG)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                    "s3:GetBucketLocation", "s3:GetEncryptionConfiguration"],
         "Resource": [f"arn:{role_arn.split(':')[1]}:s3:::{bucket}",
                      f"arn:{role_arn.split(':')[1]}:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                                       "ec2:DescribeVpcs", "ec2:DescribeNetworkInterfaces"],
         "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="studio-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="studio-access"),
                             "NoSuchEntity"))

    def studio_args(relay: str) -> dict:
        return dict(Name=ctx.unique_name("sim2real-behav-emr-studio-"), AuthMode="IAM",
                    VpcId=vpc_id, SubnetIds=[subnet_id], ServiceRole=role,
                    WorkspaceSecurityGroupId=workspace_sg, EngineSecurityGroupId=engine_sg,
                    DefaultS3Location=f"s3://{bucket}/studio/", IdpAuthUrl=_IDP_URL,
                    IdpRelayStateParameterName=relay, Tags=_TAG)

    at_limit = "RelayState" + "a" * 246
    past_limit = "RelayState" + "b" * 247
    assert (len(at_limit), len(past_limit)) == (256, 257)

    stored = {}
    for relay in (at_limit, past_limit):
        created = _create_studio(ctx, emr, **studio_args(relay))
        studio_id = created["StudioId"]
        ctx.on_cleanup(lambda sid=studio_id: _studio_gone(emr, sid, min(300.0, _left(ctx))))
        assert _STUDIO_ID.match(studio_id), f"CreateStudio returned id {studio_id!r}"
        stored[studio_id] = relay

    for studio_id, relay in stored.items():
        studio = emr.describe_studio(StudioId=studio_id)["Studio"]
        kept = studio.get("IdpRelayStateParameterName") or ""
        assert kept == relay, (
            f"{studio_id!r} reads back a relay-state name of {len(kept)} characters "
            f"(prefix {kept[:12]!r}), expected the {len(relay)} characters sent")
        assert studio.get("AuthMode") == "IAM", f"AuthMode read back as {studio.get('AuthMode')!r}"
        assert studio.get("IdpAuthUrl") == _IDP_URL, (
            f"IdpAuthUrl read back as {studio.get('IdpAuthUrl')!r}")

    deadline = time.monotonic() + 60.0
    while True:
        listed = {s["StudioId"] for page in emr.get_paginator("list_studios").paginate()
                  for s in page["Studios"]}
        missing = sorted(set(stored) - listed)
        if not missing or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert not missing, f"ListStudios never listed {len(missing)} of the created studios"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
