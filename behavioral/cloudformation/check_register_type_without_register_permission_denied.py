"""register-type-without-register-permission-denied."""

from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-type-without-register-permission-denied"
GROUP = "auth"
SERVICES = ["cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_KEY = "pkg/module.zip"


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quiet_if(undo, *gone):
    """A cleanup running ``undo`` that returns quietly only on the resource's not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _package(type_name: str) -> bytes:
    """A module package: a schema and one fragment holding a wait condition handle."""
    fragment = {"AWSTemplateFormatVersion": "2010-09-09",
                "Resources": {"Signal": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}}
    schema = {"typeName": type_name, "description": "one signal handle",
              "properties": {"Resources": {"type": "object"}}, "additionalProperties": True}
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("schema.json", json.dumps(schema))
        zf.writestr("fragments/signal.json", json.dumps(fragment))
    return out.getvalue()


def _bucket(ctx, s3) -> str:
    """A private bucket of the check's own, emptied and deleted at cleanup."""
    name = ctx.unique_name("sim2real-cfn-regperm-").lower()
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **placement)

    def _drop():
        try:
            for obj in s3.list_objects_v2(Bucket=name).get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_drop)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _LABEL})
    return name


def _grant(iam, role: str, bucket: str, with_register: bool) -> None:
    """The role's one inline policy: registry reads and the package object, RegisterType optional."""
    actions = ["cloudformation:DescribeTypeRegistration", "cloudformation:DescribeType"]
    if with_register:
        actions.append("cloudformation:RegisterType")
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": "*"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="registry", PolicyDocument=json.dumps(doc))


def _role(ctx, iam, bucket: str) -> tuple[str, str]:
    """A role this account's principals may assume, without RegisterType; returns (name, arn)."""
    name = ctx.unique_name("sim2real-cfn-regperm-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=_LABEL)["Role"]["Arn"]

    def _drop():
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_quiet_if(_drop, "NoSuchEntity"))
    _grant(iam, name, bucket, with_register=False)
    return name, arn


def _session_client(ctx, role_arn: str, session: str):
    """A CloudFormation client signed as a session of the role; a new trust takes a moment to apply."""
    sts = ctx.client("sts")
    for attempt in range(8):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            # IAM exposes no signal for when a new role becomes assumable.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    return ctx.client("cloudformation", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})


def _register_once_allowed(cfn_as, type_name: str, url: str) -> str:
    """RegisterType as the session, waiting out the propagation of a newly granted action."""
    for attempt in range(8):
        try:
            return cfn_as.register_type(Type="MODULE", TypeName=type_name,
                                        SchemaHandlerPackage=url)["RegistrationToken"]
        except ClientError as exc:
            # A policy change applies a few seconds later; nothing reports when.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _describe_outcome(cfn, type_name: str) -> tuple:
    """``(DeprecatedStatus, None)`` while DescribeType answers, else ``(code, message)``."""
    try:
        return cfn.describe_type(Type="MODULE", TypeName=type_name)["DeprecatedStatus"], None
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role session lacking cloudformation:RegisterType is denied RegisterType and no module appears;
    once the role's policy grants the action, the same request registers the module.

    Reference: https://docs.aws.amazon.com/cloudformation-cli/latest/hooks-userguide/hooks-prerequisites.html"""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    type_name = f"Sim2real::Regperm::{ctx.unique_name('M')[-20:].replace('-', '')}::MODULE"
    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_package(type_name))
    url = f"s3://{bucket}/{_KEY}"
    role, role_arn = _role(ctx, iam, bucket)
    session = "registry-probe"
    cfn_as = _session_client(ctx, role_arn, session)
    ctx.on_cleanup(_quiet_if(lambda: cfn.deregister_type(Type="MODULE", TypeName=type_name),
                             "TypeNotFoundException"))

    # The session can make the reads its policy grants.
    first = _describe_outcome(cfn_as, type_name)
    assert first[0] == "TypeNotFoundException" and first[1].startswith("The type '") and (
        first[1].endswith("' cannot be found.")), f"the session's DescribeType answered {first!r}"

    code, message = _refusal(lambda: cfn_as.register_type(Type="MODULE", TypeName=type_name,
                                                          SchemaHandlerPackage=url))
    assert code == "AccessDenied", f"RegisterType without the permission answered code {code!r}"
    # The message names the session and the type's ARN between these fixed parts.
    assert (message.startswith("User: ") and message.endswith(
        "because no identity-based policy allows the cloudformation:RegisterType action") and
        " is not authorized to perform: cloudformation:RegisterType on resource: " in message), (
        f"RegisterType without the permission answered {message!r}")
    assert _describe_outcome(cfn, type_name)[0] == "TypeNotFoundException", (
        f"the denied request still registered the module: {_describe_outcome(cfn, type_name)!r}")

    _grant(iam, role, bucket, with_register=True)
    token = _register_once_allowed(cfn_as, type_name, url)
    stop = time.monotonic() + 180
    while True:
        done = cfn_as.describe_type_registration(RegistrationToken=token)
        if done["ProgressStatus"] != "IN_PROGRESS" or time.monotonic() > stop:
            break
        time.sleep(2)
    assert done["ProgressStatus"] == "COMPLETE", f"the permitted registration ended {done!r}"
    assert _describe_outcome(cfn, type_name) == ("LIVE", None), (
        f"the module after the permitted registration: {_describe_outcome(cfn, type_name)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
