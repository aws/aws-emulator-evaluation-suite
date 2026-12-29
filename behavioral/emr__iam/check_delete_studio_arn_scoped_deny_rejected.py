"""delete-studio-arn-scoped-deny-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-studio-arn-scoped-deny-rejected"
GROUP = "studio-resource-authorization"
SERVICES = ["emr", "iam"]

_INLINE = "inline"
_NOTE = [{"Key": "sim2real", "Value": "emr-studio-arndeny"}]
_SESSION = "studio-operator"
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
    """A Deny on DeleteStudio naming one studio's ARN refuses its delete and keeps it while another
    studio is deleted; once the Deny is gone the delete succeeds and the studio answers not found.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-admin-permissions.html
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")
    net = ctx.network()

    bucket = ctx.unique_name("sim2real-xsvc-arndeny-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_ignore_missing(lambda b=bucket: _purge_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _NOTE})

    service_name = ctx.unique_name("sim2real-xsvc-arndeny-svc-")[:64]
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
            GroupName=ctx.unique_name(f"sim2real-xsvc-arndeny-{part}-"),
            Description=f"sim2real studio {part} group", VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _NOTE}])["GroupId"]
        ctx.on_cleanup(_ignore_missing(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                       "InvalidGroup.NotFound"))
        sgs[part] = gid
    ec2.authorize_security_group_ingress(GroupId=sgs["engine"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
        "UserIdGroupPairs": [{"GroupId": sgs["workspace"]}]}])

    def request(name: str, labels: list) -> dict:
        return {"Name": name, "AuthMode": "IAM", "VpcId": net.vpc_id,
                "SubnetIds": [net.subnet_ids[0]], "ServiceRole": service_arn,
                "WorkspaceSecurityGroupId": sgs["workspace"],
                "EngineSecurityGroupId": sgs["engine"],
                "DefaultS3Location": f"s3://{bucket}/workspaces/", "Tags": labels}

    def role_not_ready(code: str, message: str) -> bool:
        return code == "InvalidRequestException" and message.startswith(_ROLE_NOT_READY)

    def new_studio(prefix: str, labels: list) -> tuple:
        name = ctx.unique_name(prefix)
        made = _retry(lambda: emr.create_studio(**request(name, labels)), role_not_ready,
                      f"CreateStudio {name}")
        ctx.on_cleanup(lambda sid=made["StudioId"]: _remove_studio(emr, sid))
        sid = made["StudioId"]
        assert re.fullmatch(r"es-[A-Z0-9]+", sid), f"CreateStudio StudioId {sid!r}"
        arn = emr.describe_studio(StudioId=sid)["Studio"]["StudioArn"]
        assert arn == f"arn:{partition}:elasticmapreduce:{ctx.region}:{ctx.account}:studio/{sid}", (
            f"DescribeStudio StudioArn {arn!r} for studio {sid!r}")
        return sid, arn

    def caller_for(prefix: str, policy: str) -> tuple:
        name = ctx.unique_name(prefix)[:64]
        arn = iam.create_role(
            RoleName=name, Tags=_NOTE,
            AssumeRolePolicyDocument=_doc({"Effect": "Allow", "Action": "sts:AssumeRole",
                                           "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}),
        )["Role"]["Arn"]
        ctx.on_cleanup(_ignore_missing(lambda n=name: _remove_role(iam, n), "NoSuchEntity"))
        iam.put_role_policy(RoleName=name, PolicyName=_INLINE, PolicyDocument=policy)
        issued = _retry(lambda: sts.assume_role(RoleArn=arn, RoleSessionName=_SESSION),
                        lambda code, _m: code == "AccessDenied", "AssumeRole of the caller role")
        session = f"arn:{partition}:sts::{ctx.account}:assumed-role/{name}/{_SESSION}"
        assert issued["AssumedRoleUser"]["Arn"] == session, (
            f"AssumeRole session ARN {issued['AssumedRoleUser']['Arn']!r}")
        c = issued["Credentials"]
        client = ctx.client("emr", creds={"aws_access_key_id": c["AccessKeyId"],
                                          "aws_secret_access_key": c["SecretAccessKey"],
                                          "aws_session_token": c["SessionToken"]})
        return name, session, client

    kept_id, kept_arn = new_studio("sim2real-xsvc-arndeny-kept-", list(_NOTE))
    free_id, _free_arn = new_studio("sim2real-xsvc-arndeny-free-", list(_NOTE))
    allow = {"Effect": "Allow", "Resource": "*", "Action": [
        "elasticmapreduce:DeleteStudio", "elasticmapreduce:DescribeStudio"]}
    deny = {"Effect": "Deny", "Resource": kept_arn, "Action": "elasticmapreduce:DeleteStudio"}
    caller_name, session_arn, caller = caller_for("sim2real-xsvc-arndeny-caller-",
                                                  _doc(allow, deny))

    def gone(studio_id: str) -> tuple:
        """Poll DescribeStudio until it refuses; returns that (code, message)."""
        for attempt in range(30):
            code, message, _ok = _answer(lambda: emr.describe_studio(StudioId=studio_id))
            if code:
                return code, message
            time.sleep(min(2.0, 0.5 + attempt * 0.5))
        raise AssertionError(f"studio {studio_id!r} is still described after DeleteStudio")

    def assert_missing(found: tuple, what: str) -> None:
        code, message = found
        assert code == "InvalidRequestException" and message.startswith(
            "Studio does not exist. (Service: AWSEditors; Status Code: 400; "
            "Error Code: InvalidRequestException; Request ID: ") and message.endswith(
            "; Proxy: null)"), f"{what}: DescribeStudio answered {found!r}"

    # Positive control: the caller deletes the studio the Deny does not name.
    _retry(lambda: caller.delete_studio(StudioId=free_id),
           lambda code, _m: code == "AccessDeniedException", "DeleteStudio of the unnamed studio")
    assert_missing(gone(free_id), "the studio the Deny does not name")

    code, message, ok = _answer(lambda: caller.delete_studio(StudioId=kept_id))
    assert ok is None, f"DeleteStudio of the studio the Deny names was accepted: {ok!r}"
    expected = (f"User: {session_arn} is not authorized to perform: elasticmapreduce:DeleteStudio "
                f"on resource: {kept_arn} with an explicit deny in an identity-based policy")
    assert (code, message) == ("AccessDeniedException", expected), (
        f"DeleteStudio of the denied studio was refused with {(code, message)!r}")
    still = emr.describe_studio(StudioId=kept_id)["Studio"]
    assert still.get("StudioArn") == kept_arn, f"the refused delete left {still!r}"

    # Restore: drop the Deny; the identical delete is allowed, and the studio is gone for good.
    iam.put_role_policy(RoleName=caller_name, PolicyName=_INLINE, PolicyDocument=_doc(allow))
    _retry(lambda: caller.delete_studio(StudioId=kept_id),
           lambda c, _m: c == "AccessDeniedException", "DeleteStudio once the Deny is removed")
    assert_missing(gone(kept_id), "the studio after its allowed delete")
    code, message, ok = _answer(lambda: emr.update_studio(StudioId=kept_id, Description="late"))
    assert ok is None, f"UpdateStudio of the deleted studio was accepted: {ok!r}"
    assert_missing((code, message), "UpdateStudio of the deleted studio")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
