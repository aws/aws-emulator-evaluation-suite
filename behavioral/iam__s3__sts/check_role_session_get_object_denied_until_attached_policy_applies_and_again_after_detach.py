"""role-session-get-object-denied-until-attached-policy-applies-and-again-after-detach."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-session-get-object-denied-until-attached-policy-applies-and-again-after-detach"
GROUP = "policy-propagation"
SERVICES = ["iam", "s3", "sts"]

_KEY = "report.csv"
_BODY = b"id,total\n1,42\n"
_SESSION = "attach-probe"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _backoff(attempt: int) -> None:
    """Exponential wait between the bounded attempts of a propagation poll."""
    time.sleep(min(2.0 ** attempt, 15.0))


def _settled(read, done):
    """``read()`` once ``done(value)`` holds; IAM reads converge after a write (at most 10 reads)."""
    value = None
    for attempt in range(10):
        value = read()
        if done(value):
            return value
        time.sleep(min(2.0 ** attempt, 8.0))
    return value


def _assume(sts, role_arn: str) -> dict:
    """AssumeRole, retried while a new role's trust policy is not yet honoured (at most 10 tries)."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        _backoff(attempt)
    raise AssertionError("unreachable")


def _read(s3, bucket: str):
    """``(body, None)`` when GetObject is served, ``(None, (code, message))`` when it is refused."""
    try:
        return s3.get_object(Bucket=bucket, Key=_KEY)["Body"].read(), None
    except ClientError as exc:
        return None, (exc.response["Error"]["Code"], exc.response["Error"]["Message"])


def _until(s3, bucket: str, served: bool):
    """Poll GetObject until it is served (or refused, when ``served`` is False); at most 10 reads."""
    outcome = None
    for attempt in range(10):
        outcome = _read(s3, bucket)
        if (outcome[0] is not None) == served:
            return outcome
        _backoff(attempt)
    want = "served" if served else "refused"
    raise AssertionError(f"GetObject was never {want} within 10 polls; last outcome {outcome!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An existing role session is refused GetObject until a policy attached to its role applies,
    is then served the object, and is refused again once DetachRolePolicy takes effect.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_AttachRolePolicy.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # S3 refuses a LocationConstraint naming us-east-1
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_BODY)

    policy_name = ctx.unique_name("sim2real-xsvc-")
    policy_arn = iam.create_policy(
        PolicyName=policy_name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Policy"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_policy(PolicyArn=policy_arn), "NoSuchEntity"))
    assert policy_name.startswith("sim2real-xsvc-") and re.fullmatch(
        rf"arn:[^:]+:iam::{ctx.account}:policy/{re.escape(policy_name)}", policy_arn
    ), f"CreatePolicy returned ARN {policy_arn!r} for policy {policy_name!r}"

    role = ctx.unique_name("sim2real-xsvc-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
         "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role.startswith("sim2real-xsvc-") and re.fullmatch(
        rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn
    ), f"CreateRole returned ARN {role_arn!r} for role {role!r}"

    creds = _assume(sts, role_arn)
    assert re.fullmatch(r"ASIA[A-Z0-9]{16}", creds["AccessKeyId"]), (
        f"AssumeRole returned access key id {creds['AccessKeyId']!r}"
    )
    assert creds["SecretAccessKey"] and creds["SessionToken"], (
        "AssumeRole returned an empty secret access key or session token"
    )
    session = ctx.client("s3", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    expected = (
        "AccessDenied",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION} is not authorized to "
        f"perform: s3:GetObject on resource: \"arn:aws:s3:::{bucket}/{_KEY}\" because no "
        f"identity-based policy allows the s3:GetObject action",
    )

    body, refused = _read(session, bucket)
    assert body is None and refused == expected, (
        f"a session of a role with no policy got body {body!r} / refusal {refused!r}, "
        f"expected {expected!r}"
    )

    iam.attach_role_policy(RoleName=role, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=policy_arn), "NoSuchEntity"))
    attached = _settled(
        lambda: [p["PolicyArn"] for p in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]],
        lambda arns: arns == [policy_arn])
    assert attached == [policy_arn], f"ListAttachedRolePolicies reported {len(attached)} policies"

    body, _ = _until(session, bucket, served=True)
    assert body == _BODY, f"the same session read {body!r} once the policy applied, expected {_BODY!r}"

    iam.detach_role_policy(RoleName=role, PolicyArn=policy_arn)
    attached = _settled(
        lambda: iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"],
        lambda ps: ps == [])
    assert attached == [], f"ListAttachedRolePolicies still reported {len(attached)} policies"

    _, refused = _until(session, bucket, served=False)
    assert refused == expected, (
        f"after DetachRolePolicy the session was refused with {refused!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
