"""s3-oc-default-bucket-as-log-target-rejects-target-grants."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-oc-default-bucket-as-log-target-rejects-target-grants"
GROUP = "ownership-controls-defaults"
SERVICES = ["s3"]

_LOG_DELIVERY = "http://acs.amazonaws.com/groups/s3/LogDelivery"
_PREFIX = "access-logs/"
_REFUSED = ("AccessControlListNotSupported", "Target grants not allowed for bucket owner enforced buckets")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketLogging with TargetGrants into a default (BucketOwnerEnforced) target bucket is refused, and accepted once the target enables ACLs.

    A new bucket's default ownership disables ACLs, so log-object grants can no longer be expressed on it.
    """
    s3 = ctx.client("s3")
    source = _make_bucket(ctx, s3, "sim2real-oc-logsrc-")
    target = _make_bucket(ctx, s3, "sim2real-oc-logtgt-")
    # Runs first (LIFO): stop logging before either bucket is emptied and deleted.
    ctx.on_cleanup(lambda: s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={}))
    rules = s3.get_bucket_ownership_controls(Bucket=target)["OwnershipControls"]["Rules"]
    assert [r["ObjectOwnership"] for r in rules] == ["BucketOwnerEnforced"], (
        f"the target must carry the default BucketOwnerEnforced rule; got {rules!r}"
    )
    owner_id = s3.get_bucket_acl(Bucket=target)["Owner"]["ID"]
    # With ACLs disabled, log delivery is granted through the target's bucket policy.
    s3.put_bucket_policy(Bucket=target, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "S3ServerAccessLogsPolicy", "Effect": "Allow",
        "Principal": {"Service": "logging.s3.amazonaws.com"}, "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{target}/{_PREFIX}*",
        "Condition": {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{source}"},
                      "StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}))

    plain = {"TargetBucket": target, "TargetPrefix": _PREFIX}
    grants = [{"Grantee": {"Type": "CanonicalUser", "ID": owner_id}, "Permission": "READ"}]
    with_grants = {**plain, "TargetGrants": grants}

    # Positive control: the same target without TargetGrants is accepted.
    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={"LoggingEnabled": plain})
    got = s3.get_bucket_logging(Bucket=source)["LoggingEnabled"]
    assert (got["TargetBucket"], got["TargetPrefix"], got.get("TargetGrants")) == (target, _PREFIX, None), (
        f"logging without grants must read back target/prefix and no grants; got {got!r}"
    )

    refused = _error(lambda: s3.put_bucket_logging(
        Bucket=source, BucketLoggingStatus={"LoggingEnabled": with_grants}))
    assert refused == _REFUSED, (
        f"TargetGrants into a BucketOwnerEnforced target must be refused {_REFUSED!r}; got {refused!r}"
    )
    got = s3.get_bucket_logging(Bucket=source)["LoggingEnabled"]
    assert got.get("TargetGrants") is None and got["TargetBucket"] == target, (
        f"the refused PUT must leave the grant-less configuration in place; got {got!r}"
    )

    # Restore: enable ACLs on the target, grant log delivery, and repeat the identical PUT.
    s3.put_bucket_ownership_controls(
        Bucket=target, OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerPreferred"}]})
    s3.put_bucket_acl(Bucket=target, AccessControlPolicy={
        "Owner": {"ID": owner_id},
        "Grants": [
            {"Grantee": {"Type": "CanonicalUser", "ID": owner_id}, "Permission": "FULL_CONTROL"},
            {"Grantee": {"Type": "Group", "URI": _LOG_DELIVERY}, "Permission": "WRITE"},
            {"Grantee": {"Type": "Group", "URI": _LOG_DELIVERY}, "Permission": "READ_ACP"},
        ]})
    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={"LoggingEnabled": with_grants})
    got = s3.get_bucket_logging(Bucket=source)["LoggingEnabled"]
    read_grants = [(g["Grantee"].get("ID") == owner_id, g["Permission"]) for g in got.get("TargetGrants") or []]
    assert got["TargetBucket"] == target and read_grants == [(True, "READ")], (
        f"with ACLs enabled the identical PUT must store the one READ grant to the owner; got "
        f"target match {got['TargetBucket'] == target}, grants (owner match, permission) {read_grants!r}"
    )


def _error(fn) -> tuple:
    """The (code, message) of the ClientError fn() raises; raises AssertionError on success."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


def _make_bucket(ctx, s3, prefix: str) -> str:
    """Create a tagged bucket under a minted name and register its teardown at once."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is named only because CreateBucket refuses a LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
