"""deregister-type-without-deregister-permission-denied."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deregister-type-without-deregister-permission-denied"
GROUP = "auth"
SERVICES = ["cloudformation"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_OBJECT = "modules/pair.zip"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _module_zip(type_name: str) -> bytes:
    """A module package whose fragment declares two wait condition handles."""
    fragment = {"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "First": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
        "Second": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}}
    schema = {"typeName": type_name, "description": "a pair of handles",
              "properties": {"Resources": {"type": "object"}}, "additionalProperties": True}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("schema.json", json.dumps(schema))
        zf.writestr("fragments/pair.json", json.dumps(fragment))
    return buf.getvalue()


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object in the bucket, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, name: str) -> None:
    """Remove the role's inline policies, then the role."""
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _policy(actions: list) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": actions, "Resource": "*"}]})


def _session(ctx, role_arn: str):
    """``(session ARN, cloudformation client)`` for a session of the role."""
    sts = ctx.client("sts")
    for attempt in range(8):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="registry-janitor")
            break
        except ClientError as exc:
            # A new role's trust reaches STS a few seconds after CreateRole returns.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    creds = got["Credentials"]
    return got["AssumedRoleUser"]["Arn"], ctx.client("cloudformation", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"]})


def _type_state(cfn, type_arn: str) -> tuple:
    """``("LIVE"|"DEPRECATED", None)`` while DescribeType answers, else ``(code, None)``."""
    try:
        return cfn.describe_type(Arn=type_arn)["DeprecatedStatus"], None
    except ClientError as exc:
        return exc.response["Error"]["Code"], None


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role session whose policy lacks cloudformation:DeregisterType is denied DeregisterType on a
    registered module, which stays LIVE; once the policy grants the action, the same call
    deregisters it and DescribeType reads it DEPRECATED.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DeregisterType.html"""
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    suffix = ctx.unique_name("x")[-16:].replace("-", "")
    type_name = f"Sim2real::Dereg{suffix}::Pair::MODULE"

    bucket = ctx.unique_name("sim2real-cfn-dereg-").lower()[:63]
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAGS})
    s3.put_object(Bucket=bucket, Key=_OBJECT, Body=_module_zip(type_name))

    token = cfn.register_type(Type="MODULE", TypeName=type_name,
                              SchemaHandlerPackage=f"s3://{bucket}/{_OBJECT}")["RegistrationToken"]
    ctx.on_cleanup(_teardown(lambda: cfn.deregister_type(Type="MODULE", TypeName=type_name),
                             "TypeNotFoundException"))
    deadline = time.monotonic() + 240
    while True:
        reg = cfn.describe_type_registration(RegistrationToken=token)
        if reg["ProgressStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"module registration still in progress after 240s: {reg!r}")
        time.sleep(2)
    assert reg["ProgressStatus"] == "COMPLETE", f"module registration ended {reg!r}"
    type_arn = reg["TypeArn"]
    assert re.fullmatch(
        rf"arn:aws[-a-z]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:type/module/"
        rf"{re.escape(type_name.replace('::', '-'))}", type_arn), f"the registered type ARN is {type_arn!r}"

    role = ctx.unique_name("sim2real-cfn-dereg-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_TAGS)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="registry",
                        PolicyDocument=_policy(["cloudformation:DescribeType"]))
    session_arn, cfn_as = _session(ctx, role_arn)

    # The session's granted read answers before the refusal is graded.
    for attempt in range(8):
        seen = _type_state(cfn_as, type_arn)
        if seen[0] != "AccessDenied":
            break
        time.sleep(min(2 ** attempt, 15))
    assert seen == ("LIVE", None), f"the session's DescribeType read {seen!r}"

    try:
        answer = cfn_as.deregister_type(Arn=type_arn)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError(f"DeregisterType succeeded without the permission: {answer!r}")
    assert refused == ("AccessDenied", (
        f"User: {session_arn} is not authorized to perform: cloudformation:DeregisterType on resource: "
        f"{type_arn} because no identity-based policy allows the cloudformation:DeregisterType action")), (
        f"DeregisterType without the permission answered {refused!r}")
    assert _type_state(cfn, type_arn) == ("LIVE", None), "the denied DeregisterType removed the module"

    iam.put_role_policy(RoleName=role, PolicyName="registry", PolicyDocument=_policy(
        ["cloudformation:DescribeType", "cloudformation:DeregisterType"]))
    for attempt in range(8):
        try:
            cfn_as.deregister_type(Arn=type_arn)
            break
        except ClientError as exc:
            # The widened policy applies a few seconds after PutRolePolicy returns.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    deadline = time.monotonic() + 60
    while True:
        gone = _type_state(cfn, type_arn)
        if gone[0] == "DEPRECATED" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert gone == ("DEPRECATED", None), f"after the permitted DeregisterType: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
