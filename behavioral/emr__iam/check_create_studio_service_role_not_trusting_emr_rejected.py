"""create-studio-service-role-not-trusting-emr-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-studio-service-role-not-trusting-emr-rejected"
GROUP = "studio-service-role"
SERVICES = ["emr", "iam"]

_INLINE = "studio-storage"
_NOTE = [{"Key": "sim2real", "Value": "emr-studio-trust"}]
_RID = re.compile(r"Request ID: [0-9a-fA-F-]+;")
# EMR words a role it cannot assume this way, whether the trust is wrong or not yet visible.
_CANNOT_ASSUME = "This entity does not have permissions to assume role"
# EMR words a role whose just-written inline policy it cannot use yet.
_NO_STORAGE = "'ServiceRole' does not have permission to access the 'S3 Location'"
# EMR's words while the session it opened with a just-created role is not yet accepted.
_NEW_SESSION = "The AWS Access Key Id you provided does not exist in our records."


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


def _trust_doc(service: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})


def _storage_doc(partition: str, bucket: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetEncryptionConfiguration"],
         "Resource": f"arn:{partition}:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
         "Resource": f"arn:{partition}:s3:::{bucket}/*"}]})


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


def _create_until_assumable(emr, request: dict, what: str) -> dict:
    """CreateStudio, re-sent while EMR cannot yet assume a just-written role; returns the answer."""
    last = None
    for attempt in range(9):
        code, message, ok = _answer(lambda: emr.create_studio(**request))
        if ok is not None:
            return ok
        last = (code, message)
        if not message.startswith((_CANNOT_ASSUME, _NO_STORAGE, _NEW_SESSION)):
            break
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError(f"{what}: CreateStudio stayed refused, last answer {last!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStudio refuses a service role whose trust policy does not let EMR assume it and leaves
    no studio; once that role's trust names EMR, the identical request creates the studio.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-studio-service-role.html
    """
    emr = ctx.client("emr")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    s3 = ctx.client("s3")
    net = ctx.network()

    bucket = ctx.unique_name("sim2real-xsvc-trust-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_ignore_missing(lambda b=bucket: _purge_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _NOTE})

    # Two roles with the same storage policy: one trusted by EMR, one trusted only by EC2.
    roles = {}
    for kind, service in (("emr", "elasticmapreduce.amazonaws.com"), ("ec2", "ec2.amazonaws.com")):
        name = ctx.unique_name(f"sim2real-xsvc-trust-{kind}-")[:64]
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust_doc(service),
                              Tags=_NOTE)["Role"]["Arn"]
        ctx.on_cleanup(_ignore_missing(lambda n=name: _remove_role(iam, n), "NoSuchEntity"))
        assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
            f"CreateRole returned ARN {arn!r} for role {name!r}")
        roles[kind] = (name, arn)
    partition = roles["emr"][1].split(":")[1]
    for name, _ in roles.values():
        iam.put_role_policy(RoleName=name, PolicyName=_INLINE,
                            PolicyDocument=_storage_doc(partition, bucket))

    sgs = {}
    for part in ("workspace", "engine"):
        gid = ec2.create_security_group(
            GroupName=ctx.unique_name(f"sim2real-xsvc-trust-{part}-"),
            Description=f"sim2real studio {part} group", VpcId=net.vpc_id,
            TagSpecifications=[{"ResourceType": "security-group", "Tags": _NOTE}])["GroupId"]
        ctx.on_cleanup(_ignore_missing(lambda g=gid: ec2.delete_security_group(GroupId=g),
                                       "InvalidGroup.NotFound"))
        sgs[part] = gid
    ec2.authorize_security_group_ingress(GroupId=sgs["engine"], IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 18888, "ToPort": 18888,
        "UserIdGroupPairs": [{"GroupId": sgs["workspace"]}]}])

    def request(name: str, role_arn: str) -> dict:
        return {"Name": name, "AuthMode": "IAM", "VpcId": net.vpc_id,
                "SubnetIds": [net.subnet_ids[0]], "ServiceRole": role_arn,
                "WorkspaceSecurityGroupId": sgs["workspace"],
                "EngineSecurityGroupId": sgs["engine"],
                "DefaultS3Location": f"s3://{bucket}/workspaces/", "Tags": _NOTE}

    # Positive control: the EMR-trusted twin, written at the same moment, is accepted.
    control_name = ctx.unique_name("sim2real-xsvc-trust-ok-")
    control = _create_until_assumable(emr, request(control_name, roles["emr"][1]),
                                      "the EMR-trusted control role")
    ctx.on_cleanup(lambda sid=control["StudioId"]: _remove_studio(emr, sid))
    assert re.fullmatch(r"es-[A-Z0-9]+", control["StudioId"]), (
        f"CreateStudio StudioId {control['StudioId']!r}")

    # The one break: a role EMR is not trusted to assume, already as visible as its twin.
    broken_name = ctx.unique_name("sim2real-xsvc-trust-no-")
    broken = request(broken_name, roles["ec2"][1])
    code, message, accepted = _answer(lambda: emr.create_studio(**broken))
    if accepted is not None:
        ctx.on_cleanup(lambda sid=accepted["StudioId"]: _remove_studio(emr, sid))
    assert accepted is None, f"CreateStudio accepted a role that does not trust EMR: {accepted!r}"
    expected = (f"{_CANNOT_ASSUME} '{roles['ec2'][1]}' (Service: AWSEditors; Status Code: 400; "
                "Error Code: InvalidRequestException; Request ID: <id>; Proxy: null)")
    got = (code, _RID.sub("Request ID: <id>;", message))
    assert got == ("InvalidRequestException", expected), (
        f"CreateStudio with an EC2-trusted role was refused with {(code, message)!r}")
    assert broken_name not in _studio_names(emr), (
        f"the refused CreateStudio still left studio {broken_name!r} in ListStudios")

    # Restore: the same role now trusts EMR, and the identical request is accepted.
    iam.update_assume_role_policy(RoleName=roles["ec2"][0],
                                  PolicyDocument=_trust_doc("elasticmapreduce.amazonaws.com"))
    fixed = _create_until_assumable(emr, broken, "the role after its trust names EMR")
    ctx.on_cleanup(lambda sid=fixed["StudioId"]: _remove_studio(emr, sid))
    seen = emr.describe_studio(StudioId=fixed["StudioId"])["Studio"]
    assert (seen.get("Name"), seen.get("ServiceRole")) == (broken_name, roles["ec2"][1]), (
        f"DescribeStudio Name and ServiceRole {(seen.get('Name'), seen.get('ServiceRole'))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
