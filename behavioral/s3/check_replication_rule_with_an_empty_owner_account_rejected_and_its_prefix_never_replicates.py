"""replication-rule-with-an-empty-owner-account-rejected-and-its-prefix-never-replicates."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rule-with-an-empty-owner-account-rejected-and-its-prefix-never-replicates"
GROUP = "replication"
SERVICES = ["s3"]

_STANDING = "invoices/"
_ADDED = "archive/"
_POLL_DEADLINE_S = 600.0


def _refusal(fn):
    """``(Code, Message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected S3 to refuse the call, but it succeeded: {result!r}")


def _quiet_missing(fn, *codes):
    """Undo one create; a code naming the resource as already gone is accepted, anything else raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _purge_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        entries = page.get("Versions", []) + page.get("DeleteMarkers", [])
        if entries:
            s3.delete_objects(Bucket=bucket, Delete={
                "Objects": [{"Key": e["Key"], "VersionId": e["VersionId"]} for e in entries],
                "Quiet": True,
            })
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, prefix):
    bucket = ctx.unique_name(prefix)
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _quiet_missing(lambda: _purge_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _status(s3, bucket, key):
    """The object's ReplicationStatus, ``"<none>"`` when it carries none, ``None`` when absent."""
    try:
        head = s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return None
        raise
    return head.get("ReplicationStatus", "<none>")


def _until(read, stop, *, ctx, what):
    """Poll ``read`` until ``stop(value)``, bounded by the check's remaining time."""
    cap = _POLL_DEADLINE_S
    remaining = ctx.time_left()
    if remaining is not None:
        cap = min(cap, max(30.0, remaining - 60.0))
    give_up = time.monotonic() + cap
    gap = 1.0
    while True:
        value = read()
        if stop(value):
            return value
        if time.monotonic() > give_up:
            raise AssertionError(f"waited {cap:.0f}s for {what}; last value {value!r}")
        time.sleep(gap)
        gap = min(gap * 2, 8.0)


def _rule(rule_id, priority, prefix, destination):
    return {
        "ID": rule_id, "Priority": priority, "Status": "Enabled", "Filter": {"Prefix": prefix},
        "DeleteMarkerReplication": {"Status": "Disabled"}, "Destination": destination,
    }


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """Adding an ownership-override rule whose Account is empty is refused InvalidArgument; nothing
    is stored, so its prefix stays ineligible while the standing rule keeps replicating.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-change-owner.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    part = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role_name = ctx.unique_name("sim2real-behav-s3-eoa-")
    inline = "replicate-two-prefixes"
    created = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    role_arn = created["Role"]["Arn"]

    def _retire_role():
        _quiet_missing(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=inline),
                       "NoSuchEntity")
        _quiet_missing(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")

    ctx.on_cleanup(_retire_role)

    src = _versioned_bucket(ctx, s3, "sim2real-behav-eoa-src-")
    dst = _versioned_bucket(ctx, s3, "sim2real-behav-eoa-dst-")
    src_arn, dst_arn = f"arn:{part}:s3:::{src}", f"arn:{part}:s3:::{dst}"
    iam.put_role_policy(RoleName=role_name, PolicyName=inline, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Resource": src_arn,
             "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"]},
            {"Effect": "Allow", "Resource": f"{src_arn}/*",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"]},
            {"Effect": "Allow", "Resource": f"{dst_arn}/*",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags",
                        "s3:ObjectOwnerOverrideToBucketOwner"]},
        ],
    }))

    standing = _rule("invoices", 1, _STANDING, {"Bucket": dst_arn})
    s3.put_bucket_replication(Bucket=src, ReplicationConfiguration={
        "Role": role_arn, "Rules": [standing],
    })

    def added(account):
        return _rule("archive-to-owner", 2, _ADDED, {
            "Bucket": dst_arn, "Account": account,
            "AccessControlTranslation": {"Owner": "Destination"},
        })

    got = _refusal(lambda: s3.put_bucket_replication(Bucket=src, ReplicationConfiguration={
        "Role": role_arn, "Rules": [standing, added("")],
    }))
    assert got == ("InvalidArgument", "Account must contain a valid AccountId"), (
        f"an override rule with an empty Account must be refused InvalidArgument "
        f"'Account must contain a valid AccountId'; got {got!r}"
    )
    kept = [r["ID"] for r in s3.get_bucket_replication(Bucket=src)["ReplicationConfiguration"]["Rules"]]
    assert kept == ["invoices"], f"the refused put must leave only the standing rule; read {kept!r}"

    # fixed-wait: the role is assumed by S3 in the background, and no API reports IAM propagation.
    time.sleep(10)
    s3.put_object(Bucket=src, Key=_STANDING + "one.txt", Body=b"standing rule object\n")
    s3.put_object(Bucket=src, Key=_ADDED + "one.txt", Body=b"refused rule object\n")

    ineligible = _status(s3, src, _ADDED + "one.txt")
    assert ineligible == "<none>", (
        f"an object under the refused rule's prefix matches no stored rule and carries no "
        f"ReplicationStatus; read {ineligible!r}"
    )
    done = _until(lambda: _status(s3, src, _STANDING + "one.txt"),
                  lambda v: v in ("COMPLETED", "FAILED"), ctx=ctx,
                  what="the standing rule's object to finish replicating")
    assert done == "COMPLETED", f"the standing rule's object settled at {done!r}"
    _until(lambda: _status(s3, dst, _STANDING + "one.txt"), lambda v: v == "REPLICA", ctx=ctx,
           what="the standing rule's replica in the destination")
    stray = _status(s3, dst, _ADDED + "one.txt")
    assert stray is None, f"nothing under the refused prefix may reach the destination; read {stray!r}"

    s3.put_bucket_replication(Bucket=src, ReplicationConfiguration={
        "Role": role_arn, "Rules": [standing, added(ctx.account)],
    })
    ids = sorted(r["ID"] for r in s3.get_bucket_replication(Bucket=src)["ReplicationConfiguration"]["Rules"])
    assert ids == ["archive-to-owner", "invoices"], f"the corrected put must store both rules; read {ids!r}"
    s3.put_object(Bucket=src, Key=_ADDED + "two.txt", Body=b"corrected rule object\n")
    fixed = _until(lambda: _status(s3, src, _ADDED + "two.txt"),
                   lambda v: v in ("COMPLETED", "FAILED"), ctx=ctx,
                   what="an object under the corrected rule to finish replicating")
    assert fixed == "COMPLETED", f"an object under the corrected rule settled at {fixed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
