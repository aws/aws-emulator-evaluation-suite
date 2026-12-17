"""replication-metrics-threshold-without-replication-time-and-empty-bucket-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-metrics-threshold-without-replication-time-and-empty-bucket-arn-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_NOT_FOUND = ("ReplicationConfigurationNotFoundError", "The replication configuration was not found")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                 for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _new_versioned_bucket(ctx, s3, prefix: str) -> str:
    bucket = ctx.unique_name(prefix)[:63].lower()
    args = {"Bucket": bucket}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_LABEL]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _remove_role(iam, role: str, inline: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=inline)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _role_for(ctx, iam, source: str, target: str) -> str:
    """A role S3 can assume, allowed to read ``source`` and write replicas into ``target``."""
    role = ctx.unique_name("sim2real-rmet-")[:64]
    inline = "copy-between-own-buckets"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role, inline), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"CreateRole returned the ARN {arn!r}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateDelete"],
         "Resource": f"arn:aws:s3:::{target}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=inline, PolicyDocument=json.dumps(grants))
    return arn


def _rule(destination: dict) -> dict:
    return {"ID": "metered", "Priority": 1, "Status": "Enabled", "Filter": {"Prefix": "logs/"},
            "DeleteMarkerReplication": {"Status": "Disabled"}, "Destination": destination}


def _until_accepted(ctx, put) -> None:
    """``put()`` once the new role is usable by S3; IAM propagation has no readable condition."""
    deadline = time.monotonic() + max(10.0, min(90.0, (ctx.time_left() or 300.0) - 120.0))
    for attempt in range(10):
        try:
            put()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidArgument", "AccessDenied"):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * (attempt + 1), 10.0))


def _until_gone(ctx, s3, bucket: str) -> tuple[str, str]:
    """GetBucketReplication's refusal once the deleted configuration no longer reads back."""
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 300.0) - 120.0))
    while True:
        try:
            s3.get_bucket_replication(Bucket=bucket)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError("the deleted replication configuration still reads back")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutBucketReplication refuses Metrics with an EventThreshold but no ReplicationTime, and a
    destination Bucket ARN naming no bucket, storing nothing; Metrics beside ReplicationTime and
    the destination bucket's own ARN are accepted and read back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-time-control.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Destination.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = _new_versioned_bucket(ctx, s3, "sim2real-rmet-src-")
    target = _new_versioned_bucket(ctx, s3, "sim2real-rmet-dst-")
    role_arn = _role_for(ctx, iam, source, target)
    target_arn = f"arn:aws:s3:::{target}"
    metrics = {"Status": "Enabled", "EventThreshold": {"Minutes": 15}}

    def put(destination: dict):
        return s3.put_bucket_replication(
            Bucket=source,
            ReplicationConfiguration={"Role": role_arn, "Rules": [_rule(destination)]})

    # The legal neighbour: the same Metrics beside an enabled ReplicationTime, on the real bucket.
    legal = {"Bucket": target_arn, "Metrics": metrics,
             "ReplicationTime": {"Status": "Enabled", "Time": {"Minutes": 15}}}
    _until_accepted(ctx, lambda: put(legal))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert len(rules) == 1, f"expected the one rule stored, read back {len(rules)}"
    stored = rules[0]["Destination"]
    assert stored["Bucket"] == target_arn, "the stored destination is not the target bucket's ARN"
    assert stored.get("Metrics") == metrics, f"the stored Metrics were {stored.get('Metrics')!r}"
    assert stored.get("ReplicationTime") == legal["ReplicationTime"], (
        f"the stored ReplicationTime was {stored.get('ReplicationTime')!r}"
    )

    s3.delete_bucket_replication(Bucket=source)
    gone = _until_gone(ctx, s3, source)
    assert gone == _NOT_FOUND, f"after DeleteBucketReplication the read answered {gone!r}"

    got = _refused(lambda: put({"Bucket": target_arn, "Metrics": metrics}))
    assert got == (
        "InvalidArgument",
        "Metrics cannot contain an event threshold when ReplicationTime is not specified or Disabled",
    ), f"Metrics with an EventThreshold and no ReplicationTime answered {got!r}"
    after = _refused(lambda: s3.get_bucket_replication(Bucket=source))
    assert after == _NOT_FOUND, f"after the Metrics refusal the read answered {after!r}"

    got = _refused(lambda: put({"Bucket": "arn:aws:s3:::"}))
    assert got == ("InvalidArgument", "Failed to parse bucket ARN"), (
        f"a destination Bucket of 'arn:aws:s3:::' answered {got!r}"
    )
    after = _refused(lambda: s3.get_bucket_replication(Bucket=source))
    assert after == _NOT_FOUND, f"after the empty bucket ARN refusal the read answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
