"""access-point-tag-condition-denies-get-of-mismatched-tag-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-point-tag-condition-denies-get-of-mismatched-tag-rejected"
GROUP = "authorization"
SERVICES = ["s3control"]

SESSION = "sim2real-aptagabac"
# A fresh session key can be unknown to S3 for a few seconds, and a new grant can lag.
_PROPAGATING = {"AccessDenied", "InvalidAccessKeyId"}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed GetAccessPoint only where s3:AccessPointTag/team is blue reads the blue access
    point, is denied the green one on the same bucket, and reads it once it is retagged blue.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-tagging.html
    """
    s3 = ctx.client("s3")
    s3c = ctx.client("s3control")
    iam = ctx.client("iam")
    account = ctx.account
    # The partition is read from the caller's own ARN, so every ARN below is built from it.
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    bucket = ctx.unique_name("sim2real-apabac-").lower()
    blue = ctx.unique_name("sim2real-apabac-b-").lower()
    green = ctx.unique_name("sim2real-apabac-g-").lower()
    role = ctx.unique_name("sim2real-apabac-")

    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    for name, team in ((blue, "blue"), (green, "green")):
        s3c.create_access_point(AccountId=account, Name=name, Bucket=bucket, Tags=[
            {"Key": "sim2real", "Value": CHECK}, {"Key": "team", "Value": team}])
        ctx.on_cleanup(_teardown(
            lambda n=name: s3c.delete_access_point(AccountId=account, Name=n),
            "NoSuchAccessPoint"))

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(partition)}:iam::{account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole reported an ARN of shape {role_arn.replace(account, '<account>')!r}"
    )
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:GetAccessPoint",
        "Resource": f"arn:{partition}:s3:{ctx.region}:{account}:accesspoint/*",
        "Condition": {"StringEquals": {"s3:AccessPointTag/team": "blue"}}}]}
    iam.put_role_policy(RoleName=role, PolicyName="tag-scoped-read",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="tag-scoped-read"),
        "NoSuchEntity"))

    session = ctx.client("s3control", creds=_assume(ctx, role_arn))

    def read(name):
        return lambda: session.get_access_point(AccountId=account, Name=name)["Bucket"]

    allowed = _until_allowed(ctx, read(blue))
    assert allowed == ("ok", bucket), (
        f"the role read the blue access point as {allowed!r}; its policy allows team=blue"
    )

    green_arn = f"arn:{partition}:s3:{ctx.region}:{account}:accesspoint/{green}"
    session_arn = f"arn:{partition}:sts::{account}:assumed-role/{role}/{SESSION}"
    denied = _outcome(read(green))
    want = ("AccessDenied",
            f"User: {session_arn} is not authorized to perform: s3:GetAccessPoint on resource: "
            f"\"{green_arn}\" because no identity-based policy allows the s3:GetAccessPoint action")
    assert denied == want, (
        "the role's read of the access point tagged team=green answered "
        f"{repr(denied).replace(account, '<account>')}, expected "
        f"{repr(want).replace(account, '<account>')}"
    )

    s3c.tag_resource(AccountId=account, ResourceArn=green_arn,
                     Tags=[{"Key": "team", "Value": "blue"}])
    restored = _until_allowed(ctx, read(green))
    assert restored == ("ok", bucket), (
        f"after retagging green to team=blue the role's read answered {restored!r}"
    )


# ===== helpers =====

def _deadline(ctx, cap_s):
    left = ctx.time_left()
    left = 300.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap_s, left - 60.0))


def _outcome(fn):
    """("ok", result) or the (code, message) the call raised."""
    try:
        return "ok", fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")


def _until_allowed(ctx, fn, cap_s=50.0):
    """``_outcome(fn)``, retried while new credentials or a new grant propagate, bounded."""
    deadline = _deadline(ctx, cap_s)
    for _ in range(25):
        got = _outcome(fn)
        if got[0] not in _PROPAGATING or time.monotonic() > deadline:
            return got
        time.sleep(2)
    return got


def _assume(ctx, role_arn):
    """Credentials for a session of ``role_arn``, retried while the new role propagates."""
    sts = ctx.client("sts")
    deadline = _deadline(ctx, 50.0)
    for _ in range(25):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION)["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    raise AssertionError("the new role could not be assumed within its propagation bound")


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
