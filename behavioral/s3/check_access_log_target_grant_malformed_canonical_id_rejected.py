"""access-log-target-grant-malformed-canonical-id-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-target-grant-malformed-canonical-id-rejected"
GROUP = "server-access-logging"
SERVICES = ["s3"]

_PREFIX = "owner-grants/"
_MALFORMED = "not-a-canonical-user-id"
_REFUSED = ("InvalidArgument", "Invalid id")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log target grant whose CanonicalUser grantee carries an ID that is not a canonical ID is refused.

    The bucket owner's own canonical ID in the same position is accepted and stays stored.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Grantee.html
    """
    s3 = ctx.client("s3")
    source = _own_bucket(ctx, s3, "sim2real-cisrc-")
    dest = _own_bucket(ctx, s3, "sim2real-cidst-", ObjectOwnership="BucketOwnerPreferred")
    # Registered last so it runs first: logging stops before either bucket is deleted.
    ctx.on_cleanup(lambda: s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={}))
    _grant_log_delivery(ctx, s3, dest, source)
    owner = s3.get_bucket_acl(Bucket=dest)["Owner"]["ID"]

    def logging_for(grantee_id: str) -> dict:
        return {"LoggingEnabled": {"TargetBucket": dest, "TargetPrefix": _PREFIX, "TargetGrants": [
            {"Grantee": {"Type": "CanonicalUser", "ID": grantee_id}, "Permission": "WRITE"}]}}

    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus=logging_for(owner))
    held = _stored_ids(s3, source)
    assert held == [owner], f"the owner's canonical ID grant must be stored; got {len(held)} grant(s)"

    refused = _refusal(lambda: s3.put_bucket_logging(Bucket=source, BucketLoggingStatus=logging_for(_MALFORMED)))
    assert refused == _REFUSED, f"a malformed canonical ID must be refused {_REFUSED!r}; got {refused!r}"
    held = _stored_ids(s3, source)
    assert held == [owner], (
        f"the refused PUT must leave only the owner's grant; got {len(held)} grant(s), "
        f"malformed id present {_MALFORMED in held}"
    )


def _stored_ids(s3, source: str) -> list:
    """The canonical user IDs of the grants GetBucketLogging reports for ``source``."""
    enabled = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled") or {}
    return [(g.get("Grantee") or {}).get("ID") for g in enabled.get("TargetGrants") or []]


def _refusal(call) -> tuple:
    """The (code, message) pair ``call`` is refused with; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _grant_log_delivery(ctx, s3, dest: str, source: str) -> None:
    """Let the logging service principal write under the prefix for this one source bucket."""
    statement = {
        "Sid": "AllowServerAccessLogs",
        "Effect": "Allow",
        "Principal": {"Service": "logging.s3.amazonaws.com"},
        "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{dest}/{_PREFIX}*",
        "Condition": {
            "ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{source}"},
            "StringEquals": {"aws:SourceAccount": ctx.account},
        },
    }
    s3.put_bucket_policy(Bucket=dest, Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))


def _own_bucket(ctx, s3, prefix: str, **extra) -> str:
    """Create and tag a bucket for this check and register its deletion straight away."""
    name = ctx.unique_name(prefix)
    args = {"Bucket": name, **extra}
    # CreateBucket refuses a LocationConstraint naming us-east-1, the default Region.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, name: str) -> None:
    """Remove every object in the bucket and then the bucket; only NoSuchBucket counts as gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
            if keys:
                errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
                if errors:
                    raise RuntimeError(f"DeleteObjects kept {len(errors)} object(s): {errors[:2]!r}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
