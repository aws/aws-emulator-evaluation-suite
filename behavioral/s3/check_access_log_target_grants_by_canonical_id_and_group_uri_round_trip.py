"""access-log-target-grants-by-canonical-id-and-group-uri-round-trip."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-log-target-grants-by-canonical-id-and-group-uri-round-trip"
GROUP = "server-access-logging"
SERVICES = ["s3"]

_PREFIX = "grants/"
_LOG_GROUP = "http://acs.amazonaws.com/groups/s3/LogDelivery"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Log target grants name a grantee by canonical user ID or by group URI, and both read back.

    A later PutBucketLogging with only the group grant replaces the list rather than merging into it.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_TargetGrant.html
    """
    s3 = ctx.client("s3")
    source = _own_bucket(ctx, s3, "sim2real-grsrc-")
    dest = _own_bucket(ctx, s3, "sim2real-grdst-", ObjectOwnership="BucketOwnerPreferred")
    # Registered last so it runs first: logging stops before either bucket is deleted.
    ctx.on_cleanup(lambda: s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={}))
    _grant_log_delivery(ctx, s3, dest, source)
    owner = s3.get_bucket_acl(Bucket=source)["Owner"]["ID"]

    by_id = {"Grantee": {"Type": "CanonicalUser", "ID": owner}, "Permission": "FULL_CONTROL"}
    by_uri = {"Grantee": {"Type": "Group", "URI": _LOG_GROUP}, "Permission": "READ"}
    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={"LoggingEnabled": {
        "TargetBucket": dest, "TargetPrefix": _PREFIX, "TargetGrants": [by_id, by_uri]}})

    stored = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled") or {}
    assert (stored.get("TargetBucket"), stored.get("TargetPrefix")) == (dest, _PREFIX), (
        f"the destination and prefix must read back; got {stored.get('TargetBucket')!r}, "
        f"{stored.get('TargetPrefix')!r}"
    )
    pairs = sorted(_describe(g, owner) for g in stored.get("TargetGrants") or [])
    want = sorted([("CanonicalUser", "owner-id", "FULL_CONTROL"), ("Group", _LOG_GROUP, "READ")])
    assert pairs == want, f"both grantee forms must read back as written {want!r}; got {pairs!r}"

    s3.put_bucket_logging(Bucket=source, BucketLoggingStatus={"LoggingEnabled": {
        "TargetBucket": dest, "TargetPrefix": _PREFIX, "TargetGrants": [by_uri]}})
    replaced = s3.get_bucket_logging(Bucket=source).get("LoggingEnabled") or {}
    pairs = [_describe(g, owner) for g in replaced.get("TargetGrants") or []]
    assert pairs == [("Group", _LOG_GROUP, "READ")], (
        f"a PUT with only the group grant must replace the grant list; got {pairs!r}"
    )


def _describe(grant: dict, owner: str) -> tuple:
    """(type, identity, permission) for a stored grant, naming the owner's ID only by its role."""
    grantee = grant.get("Grantee") or {}
    kind = grantee.get("Type")
    if kind == "CanonicalUser":
        who = "owner-id" if grantee.get("ID") == owner else f"another id of {len(grantee.get('ID') or '')} chars"
    else:
        who = grantee.get("URI")
    return kind, who, grant.get("Permission")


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
