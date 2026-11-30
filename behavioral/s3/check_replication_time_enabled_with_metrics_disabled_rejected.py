"""replication-time-enabled-with-metrics-disabled-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-time-enabled-with-metrics-disabled-rejected"
GROUP = "replication-validation"
SERVICES = ["s3"]

_MISMATCH = ("InvalidArgument", "ReplicationTime and ReplicationMetrics should have the same status")


def _ignore_missing(undo, *gone_codes):
    """Run ``undo``; only the codes that mean the resource is already gone are tolerated."""
    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return _run


def _drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, prefix):
    name = ctx.unique_name(prefix)
    create = {"Bucket": name}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_ignore_missing(lambda: _drop_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _drop_role(iam, role):
    iam.delete_role_policy(RoleName=role, PolicyName="replicate-own-buckets")
    iam.delete_role(RoleName=role)


def _replication_role(ctx, iam, source, target):
    """A role S3 may assume, allowed to replicate only from ``source`` into ``target``."""
    role = ctx.unique_name("sim2real-rtcm-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: _drop_role(iam, role), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
         "Resource": f"arn:aws:s3:::{target}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="replicate-own-buckets", PolicyDocument=json.dumps(access))
    return arn


def _config(role_arn, target, rtc, metrics):
    destination = {
        "Bucket": f"arn:aws:s3:::{target}",
        "ReplicationTime": {"Status": rtc, "Time": {"Minutes": 15}},
        "Metrics": {"Status": metrics},
    }
    if rtc == "Enabled":
        # An event threshold is allowed only alongside an enabled ReplicationTime.
        destination["Metrics"]["EventThreshold"] = {"Minutes": 15}
    return {"Role": role_arn, "Rules": [{
        "ID": "whole-bucket", "Status": "Enabled", "Priority": 1, "Filter": {"Prefix": ""},
        "DeleteMarkerReplication": {"Status": "Disabled"}, "Destination": destination}]}


def _refusal(call):
    """The (code, message) a refused call carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the replication configuration was accepted: {answer.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}")


def _statuses(s3, bucket):
    """(ReplicationTime, Metrics) status of the stored rule, or None when none is stored."""
    try:
        rules = s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationConfigurationNotFoundError":
            return None
        raise
    dest = rules[0]["Destination"]
    return dest.get("ReplicationTime", {}).get("Status"), dest.get("Metrics", {}).get("Status")


def _accept(ctx, s3, bucket, config):
    """Put ``config``, retrying only while a just-created role is not yet usable by S3."""
    deadline = time.monotonic() + max(15.0, min(90.0, ctx.time_left() - 60.0))
    delay = 2.0
    for _ in range(8):
        try:
            return s3.put_bucket_replication(Bucket=bucket, ReplicationConfiguration=config)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the replication configuration was not accepted after 8 attempts")


def _converged(ctx, s3, bucket, want):
    deadline = time.monotonic() + max(10.0, min(90.0, ctx.time_left() - 30.0))
    while True:
        seen = _statuses(s3, bucket)
        if seen == want or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Enabling S3 Replication Time Control requires replication metrics enabled too: a rule with
    metrics disabled is refused and changes nothing stored, while enabled metrics with Replication
    Time Control disabled is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-time-control.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    target = _versioned_bucket(ctx, s3, "sim2real-rtcm-dst-")
    source = _versioned_bucket(ctx, s3, "sim2real-rtcm-src-")
    role_arn = _replication_role(ctx, iam, source, target)

    got = _refusal(lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role_arn, target, "Enabled", "Disabled")))
    assert got == _MISMATCH, f"ReplicationTime Enabled with Metrics Disabled was refused with {got!r}"
    assert _statuses(s3, source) is None, "the refused configuration left a replication rule stored"

    _accept(ctx, s3, source, _config(role_arn, target, "Enabled", "Enabled"))
    stored = _converged(ctx, s3, source, ("Enabled", "Enabled"))
    assert stored == ("Enabled", "Enabled"), f"the both-enabled configuration read back as {stored!r}"

    got = _refusal(lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role_arn, target, "Enabled", "Disabled")))
    assert got == _MISMATCH, f"disabling Metrics under enabled ReplicationTime was refused with {got!r}"
    stored = _statuses(s3, source)
    assert stored == ("Enabled", "Enabled"), f"after the refused update the rule reads {stored!r}"

    _accept(ctx, s3, source, _config(role_arn, target, "Disabled", "Enabled"))
    stored = _converged(ctx, s3, source, ("Disabled", "Enabled"))
    assert stored == ("Disabled", "Enabled"), (
        f"Metrics Enabled with ReplicationTime Disabled read back as {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
