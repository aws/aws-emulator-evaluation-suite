"""replication-owner-override-rule-replicates-as-a-replica-of-the-same-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-owner-override-rule-replicates-as-a-replica-of-the-same-version"
GROUP = "replication"
SERVICES = ["s3"]

_PREFIX = "ledgers/"
_KEY = _PREFIX + "2024-q4.csv"
_BODY = b"account,amount\nalpha,120\nbeta,75\n"
_REPLICATION_DEADLINE_S = 600.0


def _gone_ok(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _empty_and_delete(s3, bucket):
    """Delete every version and delete marker in ``bucket``, then the bucket."""
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role, policy):
    _gone_ok(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")
    _gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")


def _make_bucket(ctx, s3, prefix):
    name = ctx.unique_name(prefix)
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _gone_ok(lambda: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _wait_for(read, done, *, what, ctx, floor_s=30.0):
    """Re-read until ``done(value)``; the wait stops inside the check's own budget."""
    budget = _REPLICATION_DEADLINE_S
    left = ctx.time_left()
    if left is not None:
        budget = min(budget, max(floor_s, left - 60.0))
    deadline = time.monotonic() + budget
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _head(s3, bucket, key):
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return None
        raise


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A rule overriding replica ownership to the bucket owner's own account is stored as written
    and replicates: the copy lands in the destination as a REPLICA of the same version and bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-change-owner.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role = ctx.unique_name("sim2real-behav-s3-aco-")
    policy = "replicate-ledgers"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))

    source = _make_bucket(ctx, s3, "sim2real-behav-aco-src-")
    target = _make_bucket(ctx, s3, "sim2real-behav-aco-dst-")
    src_arn = f"arn:{partition}:s3:::{source}"
    dst_arn = f"arn:{partition}:s3:::{target}"
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": src_arn},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"{src_arn}/*"},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags",
                        "s3:ObjectOwnerOverrideToBucketOwner"],
             "Resource": f"{dst_arn}/*"},
        ],
    }))

    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration={
        "Role": role_arn,
        "Rules": [{
            "ID": "ledgers-to-owner", "Priority": 1, "Status": "Enabled",
            "Filter": {"Prefix": _PREFIX},
            "DeleteMarkerReplication": {"Status": "Disabled"},
            "Destination": {
                "Bucket": dst_arn, "Account": ctx.account,
                "AccessControlTranslation": {"Owner": "Destination"},
            },
        }],
    })
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    assert stored["Role"] == role_arn, f"stored role differs from the one put: {stored['Role']!r}"
    rules = stored["Rules"]
    assert len(rules) == 1, f"expected the one rule that was put, read back {rules!r}"
    dest = rules[0]["Destination"]
    assert dest.get("Account") == ctx.account, (
        f"Destination.Account must read back as the bucket owner's account; got {dest.get('Account')!r}"
    )
    assert dest.get("AccessControlTranslation") == {"Owner": "Destination"}, (
        f"AccessControlTranslation must read back as Owner=Destination; got "
        f"{dest.get('AccessControlTranslation')!r}"
    )
    assert dest["Bucket"] == dst_arn, f"Destination.Bucket read back as {dest['Bucket']!r}"

    # fixed-wait: the role is assumed by S3 in the background, and no API reports IAM propagation.
    time.sleep(10)
    version = s3.put_object(Bucket=source, Key=_KEY, Body=_BODY)["VersionId"]

    settled = _wait_for(
        lambda: (_head(s3, source, _KEY) or {}).get("ReplicationStatus"),
        lambda status: status in ("COMPLETED", "FAILED"),
        what="the source object's replication reaching a terminal status", ctx=ctx,
    )
    assert settled == "COMPLETED", f"the source object's ReplicationStatus settled at {settled!r}"

    replica = _wait_for(
        lambda: _head(s3, target, _KEY), lambda h: h is not None,
        what="the replica appearing in the destination bucket", ctx=ctx,
    )
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy must report ReplicationStatus REPLICA; got "
        f"{replica.get('ReplicationStatus')!r}"
    )
    assert replica["VersionId"] == version, (
        f"a replica keeps the source version id; source version and replica version differ "
        f"({len(version)} and {len(replica['VersionId'])} characters)"
    )
    body = s3.get_object(Bucket=target, Key=_KEY, VersionId=version)["Body"].read()
    assert body == _BODY, f"replica bytes differ from what was written: {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
