"""studio-iam-relay-state-without-idp-url-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'studio-iam-relay-state-without-idp-url-rejected'
GROUP = 'studio'
SERVICES = ['emr']

_TAGS = [{"Key": "sim2real", "Value": "studio-idp-pairing"}]
_LOGIN_URL = "https://example.com/idp/sso"
_RELAY = "RelayState"
_STUDIO_ID = re.compile(r"^es-[A-Z0-9]{10,40}$")
# The backend appends its own request id to this refusal; it is the one run-specific part.
_BACKEND_REQUEST_ID = re.compile(r"Request ID: [0-9a-fA-F-]{36}")
_PAIRING_REFUSAL = (
    "The request is invalid. When using IAM AuthMode, you must either specify both IdPAuthUrl "
    "and IdPRelayStateParameterName or none of these two parameters. (Service: AWSEditors; "
    "Status Code: 400; Error Code: InvalidRequestException; Request ID: <request-id>; Proxy: null)"
)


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


def _remaining(ctx, fallback: float = 600.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected CreateStudio to be refused, but it answered {result!r}")


def _studio_missing(exc: ClientError) -> bool:
    """Whether ``exc`` is EMR's refusal for a studio id it does not know, and no other refusal."""
    err = exc.response["Error"]
    return (err["Code"] == "InvalidRequestException"
            and err.get("Message", "").startswith("Studio does not exist."))


def _delete_studio_and_wait(emr, studio_id: str, budget_s: float) -> None:
    """Delete the studio, then poll DescribeStudio until it no longer finds it."""
    try:
        emr.delete_studio(StudioId=studio_id)
    except ClientError as exc:
        if not _studio_missing(exc):
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if _studio_missing(exc):
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"studio still described {budget_s:.0f}s after its delete")
        time.sleep(2)


def _delete_studios_named(emr, name: str, budget_s: float) -> None:
    """Delete every studio listed under ``name``: a refused create should have left none."""
    for studio in emr.get_paginator("list_studios").paginate():
        for item in studio["Studios"]:
            if item["Name"] == name:
                _delete_studio_and_wait(emr, item["StudioId"], budget_s)


def _drop_groups(ec2, engine_sg: str, workspace_sg: str) -> None:
    """The engine group's rule names the workspace group, so the engine group goes first."""
    for group in (engine_sg, workspace_sg):
        _teardown(lambda g=group: ec2.delete_security_group(GroupId=g), "InvalidGroup.NotFound")()


def _drop_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _create_when_role_ready(ctx, emr, args: dict) -> dict:
    """CreateStudio, retried while a just-created service role is not yet usable by EMR."""
    for attempt in range(10):
        try:
            return emr.create_studio(**args)
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message", "")
            settling = err["Code"] == "InvalidRequestException" and (
                "does not have permissions to assume role" in message
                or "does not have permission to access the 'S3 Location'" in message
                or "The AWS Access Key Id you provided does not exist" in message)
            if not settling or attempt == 9 or _remaining(ctx) < 120:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _studio_names(emr) -> set[str]:
    return {s["Name"] for page in emr.get_paginator("list_studios").paginate()
            for s in page["Studios"]}


def _listed_within(emr, name: str, budget_s: float) -> bool:
    """Whether ListStudios shows ``name`` before ``budget_s`` runs out (a list may trail a create)."""
    deadline = time.monotonic() + budget_s
    while name not in _studio_names(emr):
        if time.monotonic() > deadline:
            return False
        time.sleep(2)
    return True


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An IAM-mode studio takes IdpRelayStateParameterName only together with IdpAuthUrl: the name
    alone is refused and creates nothing, and the same request with the URL added creates the studio.

    Reference: https://docs.aws.amazon.com/emr/latest/APIReference/API_CreateStudio.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    emr = ctx.client("emr")

    net = ctx.network()
    groups = [{"ResourceType": "security-group", "Tags": _TAGS}]
    engine_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-emr-engine-"), Description="studio engine access",
        VpcId=net.vpc_id, TagSpecifications=groups)["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=engine_sg),
                             "InvalidGroup.NotFound"))
    workspace_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-emr-workspace-"),
        Description="studio workspace access", VpcId=net.vpc_id, TagSpecifications=groups)["GroupId"]
    ctx.on_cleanup(lambda: _drop_groups(ec2, engine_sg, workspace_sg))
    ec2.authorize_security_group_ingress(GroupId=engine_sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
         "UserIdGroupPairs": [{"GroupId": workspace_sg}]}])

    bucket = ctx.unique_name("sim2real-behav-emr-pairing-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})

    role = ctx.unique_name("sim2real-behav-emr-pairing-svc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "elasticmapreduce.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket",
                    "s3:GetBucketLocation", "s3:GetEncryptionConfiguration"],
         "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
                                       "ec2:DescribeVpcs", "ec2:DescribeNetworkInterfaces"],
         "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="studio-pairing", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="studio-pairing"),
                             "NoSuchEntity"))

    refused_name = ctx.unique_name("sim2real-behav-emr-unpaired-")
    paired_name = ctx.unique_name("sim2real-behav-emr-paired-")
    request = dict(AuthMode="IAM", VpcId=net.vpc_id,
                   SubnetIds=[net.subnet_ids[0]], ServiceRole=role,
                   WorkspaceSecurityGroupId=workspace_sg, EngineSecurityGroupId=engine_sg,
                   DefaultS3Location=f"s3://{bucket}/studio/",
                   IdpRelayStateParameterName=_RELAY, Tags=_TAGS)

    ctx.on_cleanup(lambda: _delete_studios_named(emr, refused_name, min(300.0, _remaining(ctx))))
    code, message = _refusal(lambda: emr.create_studio(Name=refused_name, **request))
    masked = _BACKEND_REQUEST_ID.sub("Request ID: <request-id>", message)
    assert (code, masked) == ("InvalidRequestException", _PAIRING_REFUSAL), (
        f"a relay-state name without IdpAuthUrl was refused with {code!r} {masked!r}")

    created = _create_when_role_ready(
        ctx, emr, dict(request, Name=paired_name, IdpAuthUrl=_LOGIN_URL))
    studio_id = created["StudioId"]
    ctx.on_cleanup(lambda: _delete_studio_and_wait(emr, studio_id, min(300.0, _remaining(ctx))))
    assert _STUDIO_ID.match(studio_id), f"CreateStudio returned id {studio_id!r}"

    studio = emr.describe_studio(StudioId=studio_id)["Studio"]
    got = (studio.get("Name"), studio.get("AuthMode"), studio.get("IdpAuthUrl"),
           studio.get("IdpRelayStateParameterName"))
    assert got == (paired_name, "IAM", _LOGIN_URL, _RELAY), (
        f"the paired studio reads back name/auth/url/relay as {got!r}")
    assert _listed_within(emr, paired_name, 60.0), "ListStudios never listed the paired studio"
    # The paired studio, created after the refusal, already lists, so a studio the refused
    # request had stored would list too.
    assert refused_name not in _studio_names(emr), "the refused CreateStudio still left a studio"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
