"""bucket-policy-statement-with-action-and-notaction-rejected-notaction-alone-accepted."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-statement-with-action-and-notaction-rejected-notaction-alone-accepted"
GROUP = "bucket-policy"
SERVICES = ["s3"]


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_bucket(s3, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _put(s3, bucket: str, statement: dict):
    return s3.put_bucket_policy(
        Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    )


def _stored(s3, bucket: str) -> dict:
    """The single statement GetBucketPolicy returns."""
    doc = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    stmts = doc["Statement"]
    assert isinstance(stmts, list) and len(stmts) == 1, f"stored policy holds statements {stmts!r}"
    return stmts[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A bucket policy statement using NotAction alone is accepted and read back with its NotAction,
    for Deny to '*' and Allow to the own account; one naming both Action and NotAction is refused.
    """
    s3 = ctx.client("s3")
    sts = ctx.client("sts")
    account = sts.get_caller_identity()["Account"]
    assert account.isdigit() and len(account) == 12, f"caller account has shape {len(account)} chars"
    root = f"arn:aws:iam::{account}:root"

    bucket = ctx.unique_name("sim2real-notaction-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    objects = f"arn:aws:s3:::{bucket}/*"

    deny = {
        "Sid": "DenyAllButReadWrite",
        "Effect": "Deny",
        "Principal": "*",
        "NotAction": ["s3:GetObject", "s3:PutObject"],
        "Resource": objects,
    }
    resp = _put(s3, bucket, deny)
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"PutBucketPolicy of the Deny NotAction statement answered "
        f"{resp['ResponseMetadata']['HTTPStatusCode']!r}, expected 204"
    )
    got = _stored(s3, bucket)
    assert got.get("NotAction") == ["s3:GetObject", "s3:PutObject"], (
        f"stored Deny statement carries NotAction {got.get('NotAction')!r}"
    )
    assert "Action" not in got and got["Effect"] == "Deny", f"stored Deny statement is {got!r}"

    allow = {
        "Sid": "AllowOwnAccountAllButDelete",
        "Effect": "Allow",
        "Principal": {"AWS": root},
        "NotAction": "s3:DeleteObject",
        "Resource": objects,
    }
    resp = _put(s3, bucket, allow)
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"PutBucketPolicy of the Allow NotAction statement answered "
        f"{resp['ResponseMetadata']['HTTPStatusCode']!r}, expected 204"
    )
    got = _stored(s3, bucket)
    assert got.get("NotAction") == "s3:DeleteObject", (
        f"stored Allow statement carries NotAction {got.get('NotAction')!r}"
    )
    assert got.get("Principal") == {"AWS": root}, (
        f"stored Allow statement names a principal of shape {type(got.get('Principal')).__name__}, "
        "not the caller's account root"
    )

    both = dict(allow, Sid="ActionBesideNotAction", Action="s3:GetObject")
    code, message = _refusal(lambda: _put(s3, bucket, both))
    assert (code, message) == ("MalformedPolicy", "Statement/policy already has instance of Action"), (
        f"a statement with both Action and NotAction was refused {(code, message)!r}"
    )
    got = _stored(s3, bucket)
    assert got.get("Sid") == "AllowOwnAccountAllButDelete" and "Action" not in got, (
        f"the refused policy replaced the stored one: {got!r}"
    )

    neighbour = {k: v for k, v in both.items() if k != "Action"}
    resp = _put(s3, bucket, neighbour)
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"the same statement without Action answered {resp['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    got = _stored(s3, bucket)
    assert got.get("Sid") == "ActionBesideNotAction" and got.get("NotAction") == "s3:DeleteObject", (
        f"after the accepted neighbour the stored statement is {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
