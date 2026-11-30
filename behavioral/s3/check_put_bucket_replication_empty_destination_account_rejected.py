"""put-bucket-replication-empty-destination-account-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-replication-empty-destination-account-rejected"
GROUP = "replication"
SERVICES = ["s3"]


def _swallow_missing(undo, *codes):
    """A cleanup calling ``undo`` that tolerates only the resource's not-found codes."""
    def runner():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return runner


def _wipe(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for row in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=row["Key"], VersionId=row["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, bucket):
    req = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        req["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**req)
    ctx.on_cleanup(_swallow_missing(lambda: _wipe(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _replication_role(ctx, iam, source, target):
    role = ctx.unique_name("sim2real-repl-")
    # The account itself is trusted too, so the check can see when the new role is assumable.
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com", "AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow",
         "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
         "Resource": f"arn:aws:s3:::{target}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_swallow_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="replicate"), "NoSuchEntity"))
    return arn


def _role_not_ready(exc):
    """True for a refusal naming the replication role, which a just-created role can draw."""
    err = exc.response["Error"]
    return (err.get("Code") == "InvalidArgument"
            and "role" in (err.get("Message") or "").lower())


def _first_use(ctx, fn):
    """Call ``fn``, retrying a bounded number of times only while the new role is propagating."""
    pause = 1.0
    for _ in range(8):
        try:
            return fn()
        except ClientError as exc:
            left = ctx.time_left()
            if not _role_not_ready(exc) or (left is not None and left < pause + 30.0):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 16.0)
    return fn()


def _await_assumable(ctx, sts, role_arn):
    """Assume the new role until STS accepts it, a bounded number of times, before S3 uses it."""
    pause = 1.0
    for attempt in range(10):
        try:
            sts.assume_role(RoleArn=role_arn, RoleSessionName="propagation-probe",
                            DurationSeconds=900)
            return
        except ClientError as exc:
            left = ctx.time_left()
            if (exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9
                    or (left is not None and left < pause + 60.0)):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)


def _refused(fn):
    """``(code, message)`` of the refusal; an accepted call raises naming its answer."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a success: {reply!r}")


def _replica_status(ctx, s3, bucket, key, wanted):
    """Poll HeadObject on ``key`` until its replication status is ``wanted``; raise on timeout."""
    left = ctx.time_left()
    deadline = time.monotonic() + (300.0 if left is None else max(20.0, min(300.0, left - 30.0)))
    seen, pause = None, 1.0
    while time.monotonic() < deadline:
        try:
            seen = s3.head_object(Bucket=bucket, Key=key).get("ReplicationStatus")
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("404", "NoSuchKey"):
                raise
            seen = "absent"
        if seen == wanted:
            return seen
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"{key!r} in the {'source' if wanted == 'COMPLETED' else 'destination'} "
                         f"bucket reads replication status {seen!r}, never {wanted!r}")


def _config(role_arn, target, account):
    return {"Role": role_arn, "Rules": [{
        "ID": "mirror-all", "Priority": 1, "Status": "Enabled", "Filter": {"Prefix": ""},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {"Bucket": f"arn:aws:s3:::{target}", "Account": account},
    }]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A replication destination whose Account element is empty is refused with InvalidArgument
    and stores nothing, so a new object is not replicated; the same rule naming the bucket
    owner's account is accepted, and a later object reaches the destination as a replica.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-status.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-replsrc-")
    target = ctx.unique_name("sim2real-repldst-")
    # The role is registered first so its teardown runs after both buckets are gone.
    role_arn = _replication_role(ctx, iam, source, target)
    _versioned_bucket(ctx, s3, source)
    _versioned_bucket(ctx, s3, target)

    got = _refused(lambda: _first_use(ctx, lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role_arn, target, ""))))
    assert got == ("InvalidArgument", "Account must contain a valid AccountId"), (
        f"an empty destination Account gave {got!r}"
    )

    absent = _refused(lambda: s3.get_bucket_replication(Bucket=source))
    assert absent == ("ReplicationConfigurationNotFoundError",
                      "The replication configuration was not found"), (
        f"after the refusal GetBucketReplication gave {absent!r}"
    )

    before = "before/unreplicated.txt"
    s3.put_object(Bucket=source, Key=before, Body=b"written while no rule is stored")
    head = s3.head_object(Bucket=source, Key=before)
    assert "ReplicationStatus" not in head, (
        f"an object written after the refusal reads status {head.get('ReplicationStatus')!r}"
    )

    _first_use(ctx, lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role_arn, target, ctx.account)))
    ctx.on_cleanup(_swallow_missing(lambda: s3.delete_bucket_replication(Bucket=source),
                                    "NoSuchBucket"))
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    rules = stored["Rules"]
    assert len(rules) == 1, f"stored configuration holds {len(rules)} rules"
    dest = rules[0]["Destination"]
    assert (dest["Bucket"], dest.get("Account")) == (f"arn:aws:s3:::{target}", ctx.account), (
        f"stored destination bucket matches: {dest['Bucket'] == f'arn:aws:s3:::{target}'}, "
        f"account matches the owner: {dest.get('Account') == ctx.account}"
    )
    assert stored["Role"] == role_arn, "the stored Role is not the role the rule named"

    # S3 assumes the role only when it replicates, so the object waits until the role is usable
    # and is never marked FAILED for a role that was still propagating.
    _await_assumable(ctx, ctx.client("sts"), role_arn)
    key = "after/replicated.txt"
    body = b"replicated to the destination bucket"
    s3.put_object(Bucket=source, Key=key, Body=body)
    _replica_status(ctx, s3, target, key, "REPLICA")
    _replica_status(ctx, s3, source, key, "COMPLETED")
    copy = s3.get_object(Bucket=target, Key=key)["Body"].read()
    assert copy == body, f"the replica holds {len(copy)} bytes, the source object {len(body)}"
    missing = _refused(lambda: s3.head_object(Bucket=target, Key=before))
    assert missing[0] == "404", (
        f"the object written before the rule reads {missing!r} in the destination"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
