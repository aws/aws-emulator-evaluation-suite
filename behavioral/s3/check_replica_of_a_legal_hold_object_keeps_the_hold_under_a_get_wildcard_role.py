"""replica-of-a-legal-hold-object-keeps-the-hold-under-a-get-wildcard-role."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-of-a-legal-hold-object-keeps-the-hold-under-a-get-wildcard-role"
GROUP = "replication"
SERVICES = ["s3"]

_BODY = b"quarterly ledger, sealed for review\n"
_SETTLED = {"COMPLETED", "FAILED", "REPLICA"}


def _wait_s(ctx, want: float, floor: float = 15.0) -> float:
    """``want`` seconds, held under what the runner still allows, never below ``floor``."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(floor, min(want, left - 30.0))


def _locked_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name, "ObjectLockEnabledForBucket": True}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _settle_then_empty(s3, bucket: str, budget_s: float) -> None:
    """Wait out any version still replicating, lift each legal hold, delete every version and
    the bucket; a replica landing late is emptied again within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    for attempt in range(8):
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                for v in page.get("Versions", []):
                    key, vid = v["Key"], v["VersionId"]
                    while True:
                        status = s3.head_object(Bucket=bucket, Key=key, VersionId=vid).get(
                            "ReplicationStatus"
                        )
                        if status is None or status in _SETTLED or time.monotonic() > deadline:
                            break
                        time.sleep(2)
                    s3.put_object_legal_hold(
                        Bucket=bucket, Key=key, VersionId=vid, LegalHold={"Status": "OFF"}
                    )
                    s3.delete_object(Bucket=bucket, Key=key, VersionId=vid)
                for m in page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"bucket still not empty after 8 rounds of emptying: {bucket}")


def _drop_role(iam, role: str, policy: str) -> None:
    for undo in (
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
        lambda: iam.delete_role(RoleName=role),
    ):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _drop_replication(s3, bucket: str) -> None:
    try:
        s3.delete_bucket_replication(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _role_usable(ctx, sts, role_arn: str, source: str) -> None:
    """Block until the role can be assumed and its s3:Get* grant answers on the source bucket,
    so the first replication never runs on a role IAM has not yet propagated."""
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    last = None
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="readiness")["Credentials"]
            as_role = ctx.client("s3", creds={
                "aws_access_key_id": creds["AccessKeyId"],
                "aws_secret_access_key": creds["SecretAccessKey"],
                "aws_session_token": creds["SessionToken"],
            })
            as_role.get_object_lock_configuration(Bucket=source)
            return
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last not in ("AccessDenied", "InvalidAccessKeyId", "InvalidClientTokenId"):
                raise
        if time.monotonic() > deadline:
            break
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"the replication role never became usable; last answer {last!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Replicating from an Object Lock bucket through a role granted s3:Get* on the source
    copies a legal-hold object to the destination with the same version id and the hold ON.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/setting-repl-config-perm-overview.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    source = ctx.unique_name("sim2real-lhsrc-")
    target = ctx.unique_name("sim2real-lhdst-")

    role = ctx.unique_name("sim2real-lhrepl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
             "Action": "sts:AssumeRole"},
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "sts:AssumeRole"},
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    policy = "replicate-locked-objects"
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:Get*", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{source}", f"arn:aws:s3:::{source}/*"]},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"arn:aws:s3:::{target}/*"},
        ],
    }))

    for bucket in (source, target):
        _locked_bucket(ctx, s3, bucket)
        ctx.on_cleanup(lambda b=bucket: _settle_then_empty(s3, b, 45.0))
        s3.put_bucket_tagging(
            Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
        )

    _role_usable(ctx, sts, role_arn, source)
    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration={
        "Role": role_arn,
        "Rules": [{
            "ID": "all-objects",
            "Priority": 1,
            "Status": "Enabled",
            "Filter": {"Prefix": ""},
            "DeleteMarkerReplication": {"Status": "Disabled"},
            "Destination": {"Bucket": f"arn:aws:s3:::{target}"},
        }],
    })
    ctx.on_cleanup(lambda: _drop_replication(s3, source))

    key = "sealed/ledger.txt"
    put = s3.put_object(
        Bucket=source, Key=key, Body=_BODY, ObjectLockLegalHoldStatus="ON",
        ChecksumAlgorithm="SHA256",
    )
    version = put["VersionId"]

    deadline = time.monotonic() + _wait_s(ctx, 240.0)
    while True:
        status = s3.head_object(Bucket=source, Key=key, VersionId=version).get("ReplicationStatus")
        if status in ("COMPLETED", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "COMPLETED", f"the source version's ReplicationStatus settled at {status!r}"

    replica = s3.head_object(Bucket=target, Key=key)
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy reports ReplicationStatus {replica.get('ReplicationStatus')!r}"
    )
    assert replica["VersionId"] == version, "the replica's version id differs from the source's"
    hold = s3.get_object_legal_hold(Bucket=target, Key=key, VersionId=version)["LegalHold"]
    assert hold == {"Status": "ON"}, f"the replica's legal hold reads {hold!r}"
    assert replica.get("ObjectLockLegalHoldStatus") == "ON", (
        f"HeadObject on the replica reports legal hold {replica.get('ObjectLockLegalHoldStatus')!r}"
    )
    body = s3.get_object(Bucket=target, Key=key, VersionId=version)["Body"].read()
    assert body == _BODY, f"the replica's body is {body[:60]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
