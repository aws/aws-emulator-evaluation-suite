"""task-role-get-bucket-wildcard-reads-bucket-config-but-is-denied-get-bucket-encryption."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "task-role-get-bucket-wildcard-reads-bucket-config-but-is-denied-get-bucket-encryption"
GROUP = "auth_enforcement"
SERVICES = ["ecs", "iam", "s3"]

#: A fresh role is assumable, and its policy reaches S3, within seconds; the bound covers the
#: tail. A ceiling to fail at, never an asserted latency.
_PROPAGATION_DEADLINE_S = 240.0
_SESSION = "sim2real-ebecs"
_FLAGS = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True,
          "RestrictPublicBuckets": True}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A task role granted s3:GetBucket* reads the deployment bucket's policy, versioning and public
    access block, but GetBucketEncryption is AccessDenied for s3:GetEncryptionConfiguration; a twin
    role holding that one extra action reads AES256.
    """
    s3, iam, ecs = ctx.client("s3"), ctx.client("iam"), ctx.client("ecs")
    bucket, policy = _deployment_bucket(ctx, s3)
    grant = _task_role_grant(bucket)
    role = _role(ctx, iam, "sim2real-ebecs-task-", grant)
    twin_grant = {"Version": "2012-10-17", "Statement": grant["Statement"] + [
        {"Effect": "Allow", "Action": "s3:GetEncryptionConfiguration",
         "Resource": f"arn:aws:s3:::{bucket}"}]}
    twin = _role(ctx, iam, "sim2real-ebecs-twin-", twin_grant)

    # The role under test is the one the task definition launches with, read back from ECS.
    family = ctx.unique_name("sim2real-ebecs-")
    td_arn = ecs.register_task_definition(
        family=family, cpu="256", memory="512", networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"], taskRoleArn=role["arn"],
        containerDefinitions=[{"name": "CodeTestContainer", "essential": True,
                               "image": "public.ecr.aws/amazonlinux/amazonlinux:2023"}],
    )["taskDefinition"]["taskDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: _drop_task_def(ecs, td_arn), "ClientException"))
    derived = ecs.describe_task_definition(taskDefinition=td_arn)["taskDefinition"]["taskRoleArn"]
    assert derived == role["arn"], f"the task definition should name the task role, names {derived!r}"

    task = ctx.client("s3", creds=_session(ctx, derived))
    twin_s3 = ctx.client("s3", creds=_session(ctx, twin["arn"]))

    # Positive control: s3:GetBucket* admits GetBucketPolicy, GetBucketVersioning and
    # GetPublicAccessBlock, and each reads the owner's configuration back.
    got = _poll(lambda: _allowed(lambda: task.get_bucket_policy(Bucket=bucket)),
                lambda r: r is not None, description="the task role's GetBucketPolicy allowed")
    assert json.loads(got["Policy"])["Statement"] == policy["Statement"], (
        f"the task role should read the TLS-only statement, read {got['Policy']!r}")
    ver = task.get_bucket_versioning(Bucket=bucket)
    assert "Status" not in ver, f"a never-versioned bucket carries no Status, read {ver.get('Status')!r}"
    pab = task.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    assert pab == _FLAGS, f"the task role should read all four public access block flags, read {pab!r}"

    # Twin (beat 6): the identical GetBucketEncryption succeeds with s3:GetEncryptionConfiguration.
    enc = _poll(lambda: _allowed(lambda: twin_s3.get_bucket_encryption(Bucket=bucket)),
                lambda r: r is not None, description="the twin role's GetBucketEncryption allowed")
    algos = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
             for r in enc["ServerSideEncryptionConfiguration"]["Rules"]]
    assert algos == ["AES256"], f"the twin should read SSE-S3 default encryption, read {algos!r}"

    # The refusal: GetBucketEncryption authorizes as s3:GetEncryptionConfiguration, which
    # s3:GetBucket* does not match.
    got = _refusal(lambda: task.get_bucket_encryption(Bucket=bucket))
    action = "s3:GetEncryptionConfiguration"
    assert got == ("AccessDenied", (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role['name']}/{_SESSION} is not authorized "
        f'to perform: {action} on resource: "arn:aws:s3:::{bucket}" because no identity-based '
        f"policy allows the {action} action")), (
        f"the task role's GetBucketEncryption should be refused for {action}, got {got!r}")


# ===== helpers =====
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


def _task_role_grant(bucket: str) -> dict:
    """The CDK grantRead statement the estate's task role holds on the deployment bucket."""
    arn = f"arn:aws:s3:::{bucket}"
    return {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject*", "s3:GetBucket*", "s3:List*"],
         "Resource": [arn, f"{arn}/*"]}]}


def _deployment_bucket(ctx, s3) -> tuple:
    """The estate's DeploymentBucket: SSE-S3, public access blocked, TLS-only bucket policy."""
    bucket = ctx.unique_name("sim2real-ebecs-deploy-")
    kw = {"Bucket": bucket}
    # us-east-1 alone REJECTS an explicit LocationConstraint, so only that value is special-cased.
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [
        {"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]})
    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=_FLAGS)
    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    arn = f"arn:aws:s3:::{bucket}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "s3:*",
         "Resource": [arn, f"{arn}/*"], "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    return bucket, policy


def _role(ctx, iam, prefix: str, policy: dict) -> dict:
    """A role this account may assume, holding ``policy`` inline, torn down with the check."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "sts:AssumeRole"}]}
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[
        {"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}])["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName="DefaultPolicy", PolicyDocument=json.dumps(policy))
    return {"name": name, "arn": arn}


def _session(ctx, role_arn: str) -> dict:
    """AssumeRole, retrying ONLY the not-yet-assumable refusal of a fresh role, bounded."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() >= deadline:
                raise
        time.sleep(3)


def _allowed(fn):
    """fn()'s response, or None while the session is still refused (policy propagation)."""
    try:
        return fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "AccessDenied":
            return None
        raise


def _refusal(fn) -> tuple:
    """(code, message) fn() raises; RAISES if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call was expected to be refused, but it succeeded")


def _poll(probe, predicate, *, timeout_s=_PROPAGATION_DEADLINE_S, interval_s=3.0,
          description="condition"):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last={last!r}")
        time.sleep(interval_s)


def _drop_task_def(ecs, td):
    ecs.deregister_task_definition(taskDefinition=td)
    ecs.delete_task_definitions(taskDefinitions=[td])


def _drop_role(iam, name):
    for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=p)
    iam.delete_role(RoleName=name)


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
