"""create-studio-with-tags-without-add-tags-permission-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-with-tags-without-add-tags-permission-rejected"
GROUP = "studio-tag-on-create"
SERVICES = ["emr", "iam"]

_INLINE = "inline"
_NOTE = [{"Key": "sim2real", "Value": "emr-studio-tagcreate"}]
_SESSION = "studio-builder"
# EMR's words while a just-written service role or its policy is not yet usable to it.
_ROLE_NOT_READY = (
    "This entity does not have permissions to assume role",
    "'ServiceRole' does not have permission to access the 'S3 Location'",
    "The AWS Access Key Id you provided does not exist in our records.",
)


def _ignore_missing(undo, *codes: str):
    """Cleanup wrapper: run undo(), treating only the given not-found codes as already done."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _answer(call):
    """(code, message, response): code and message empty when the call was accepted."""
    try:
        return "", "", call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""), None


def _doc(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _remove_role(iam, name: str) -> None:
    try:
        iam.delete_role_policy(RoleName=name, PolicyName=_INLINE)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=name)


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _studio_missing(exc: ClientError) -> bool:
    """Whether EMR answered that the studio does not exist (its not-found refusal)."""
    err = exc.response["Error"]
    return (err["Code"] == "InvalidRequestException"
            and err.get("Message", "").startswith("Studio does not exist."))


def _remove_studio(emr, studio_id: str) -> None:
    """DeleteStudio, then poll DescribeStudio until the studio is no longer found."""
    try:
        emr.delete_studio(StudioId=studio_id)
    except ClientError as exc:
        if _studio_missing(exc):
            return
        raise
    for attempt in range(30):
        try:
            emr.describe_studio(StudioId=studio_id)
        except ClientError as exc:
            if _studio_missing(exc):
                return
            raise
        time.sleep(min(2.0, 0.5 + attempt * 0.5))
    raise AssertionError(f"studio {studio_id!r} is still described after DeleteStudio")


def _studio_names(emr) -> set:
    names = set()
    for page in emr.get_paginator("list_studios").paginate():
        names.update(s.get("Name", "") for s in page.get("Studios", []))
    return names


def _retry(call, waiting_on, what: str):
    """call() re-sent, with backoff, while its refusal is one waiting_on(code, message) accepts."""
    last = None
    for attempt in range(9):
        code, message, ok = _answer(call)
        if ok is not None:
            return ok
        last = (code, message)
        if not waiting_on(code, message):
            break
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{what}: still refused, last answer {last!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStudio with Tags is also authorized as elasticmapreduce:AddTags: a caller lacking it is
    refused and gets no studio, though it creates one untagged; granting AddTags admits the call.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-admin-permissions.html
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")
    net = ctx.network()

    bucket = ctx.unique_name("sim2real-xsvc-tagc-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_ignore_missing(lambda b=bucket: _purge_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _NOTE})

    service_name = ctx.unique_name("sim2real-xsvc-tagc-svc-")[:64]
    service_arn = iam.create_role(
        RoleName=service_name, Tags=_NOTE,
        AssumeRolePolicyDocument=_doc({"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "elasticmapreduce.amazonaws.com"}}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda n=service_name: _remove_role(iam, n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(service_name)}",
                        service_arn), f"CreateRole returned ARN {service_arn!r}"
    partition = service_arn.split(":")[1]
    iam.put_role_policy(RoleName=service_name, PolicyName=_INLINE, PolicyDocument=_doc(
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
         "Resource": f"arn:{partition}:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:{partition}:s3:::{bucket}/*"}))

    sgs = {}
    for part in ("workspace", "engine"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-xsvc-tagc-{part}-"),
            Description=f"sim2real studio {part} group", VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _NOTE}])["GroupId"]
        ctx.on_cleanup(_ignore_missing(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                       "InvalidGroup.NotFound"))
        sgs[part] = gid
    ec2.authorize_security_group_ingress(GroupId=sgs["engine"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
        "UserIdGroupPairs": [{"GroupId": sgs["workspace"]}]}])

    def request(name: str, labels=None) -> dict:
        shape = {"Name": name, "AuthMode": "IAM", "VpcId": net.vpc_id,
                 "SubnetIds": [net.subnet_ids[0]], "ServiceRole": service_arn,
                 "WorkspaceSecurityGroupId": sgs["workspace"],
                 "EngineSecurityGroupId": sgs["engine"],
                 "DefaultS3Location": f"s3://{bucket}/workspaces/"}
        if labels is not None:
            shape["Tags"] = labels
        return shape

    def role_not_ready(code: str, message: str) -> bool:
        return code == "InvalidRequestException" and message.startswith(_ROLE_NOT_READY)

    base = [{"Action": ["elasticmapreduce:CreateStudio", "elasticmapreduce:ListStudios",
                        "elasticmapreduce:DescribeStudio"], "Effect": "Allow", "Resource": "*"},
            {"Action": "iam:PassRole", "Effect": "Allow", "Resource": service_arn}]
    caller_name = ctx.unique_name("sim2real-xsvc-tagc-caller-")[:64]
    caller_arn = iam.create_role(
        RoleName=caller_name, Tags=_NOTE,
        AssumeRolePolicyDocument=_doc({"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda n=caller_name: _remove_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=caller_name, PolicyName=_INLINE, PolicyDocument=_doc(*base))
    issued = _retry(lambda: sts.assume_role(RoleArn=caller_arn, RoleSessionName=_SESSION),
                    lambda code, _m: code == "AccessDenied", "AssumeRole of the caller role")
    creds = issued["Credentials"]
    caller = ctx.client("emr", creds={"aws_access_key_id": creds["AccessKeyId"],
                                      "aws_secret_access_key": creds["SecretAccessKey"],
                                      "aws_session_token": creds["SessionToken"]})
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/{_SESSION}"
    assert issued["AssumedRoleUser"]["Arn"] == session_arn, (
        f"AssumeRole session ARN {issued['AssumedRoleUser']['Arn']!r}")

    # Positive control, the legal neighbour: the same caller creates an untagged studio.
    plain_name = ctx.unique_name("sim2real-xsvc-tagc-plain-")
    plain = _retry(lambda: caller.create_studio(**request(plain_name)),
                   lambda c, m: c == "AccessDeniedException" or role_not_ready(c, m),
                   "untagged CreateStudio by the caller")
    ctx.on_cleanup(lambda sid=plain["StudioId"]: _remove_studio(emr, sid))
    assert re.fullmatch(r"es-[A-Z0-9]+", plain["StudioId"]), (
        f"CreateStudio StudioId {plain['StudioId']!r}")
    assert emr.describe_studio(StudioId=plain["StudioId"])["Studio"].get("Tags", []) == [], (
        "the untagged studio must describe with no tags")

    # The one break: the same request carrying Tags, from a caller without AddTags.
    labels = [{"Key": "team", "Value": "analytics"}, *_NOTE]
    tagged_name = ctx.unique_name("sim2real-xsvc-tagc-tagged-")
    tagged = request(tagged_name, labels)
    code, message, accepted = _answer(lambda: caller.create_studio(**tagged))
    if accepted is not None:
        ctx.on_cleanup(lambda sid=accepted["StudioId"]: _remove_studio(emr, sid))
    assert accepted is None, f"tagged CreateStudio without AddTags was accepted: {accepted!r}"
    expected = (f"User: {session_arn} is not authorized to perform: elasticmapreduce:AddTags on "
                f"resource: arn:{partition}:elasticmapreduce:{ctx.region}:{ctx.account}:studio/* "
                "because no identity-based policy allows the elasticmapreduce:AddTags action")
    assert (code, message) == ("AccessDeniedException", expected), (
        f"tagged CreateStudio without elasticmapreduce:AddTags was refused with {(code, message)!r}")
    assert tagged_name not in _studio_names(emr), (
        f"the refused CreateStudio still left studio {tagged_name!r} in ListStudios")

    # Restore: grant AddTags; the identical tagged request is accepted and its tags are stored.
    base[0]["Action"].append("elasticmapreduce:AddTags")
    iam.put_role_policy(RoleName=caller_name, PolicyName=_INLINE, PolicyDocument=_doc(*base))
    made = _retry(lambda: caller.create_studio(**tagged),
                  lambda c, _m: c == "AccessDeniedException", "tagged CreateStudio with AddTags")
    ctx.on_cleanup(lambda sid=made["StudioId"]: _remove_studio(emr, sid))
    seen = emr.describe_studio(StudioId=made["StudioId"])["Studio"]
    stored = sorted((t["Key"], t["Value"]) for t in seen.get("Tags", []))
    assert stored == sorted((t["Key"], t["Value"]) for t in labels), (
        f"DescribeStudio tags {stored!r}, expected the request's {labels!r}")
    assert seen.get("Name") == tagged_name, f"DescribeStudio Name {seen.get('Name')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
