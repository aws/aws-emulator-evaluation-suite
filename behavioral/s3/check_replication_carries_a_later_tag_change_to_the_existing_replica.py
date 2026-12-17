"""replication-carries-a-later-tag-change-to-the-existing-replica."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-carries-a-later-tag-change-to-the-existing-replica"
GROUP = "replication"
SERVICES = ["s3"]


def _trust(account: str, partition: str) -> str:
    """S3 assumes the role; the account itself may too, to observe that the role is usable."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"},
        {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
         "Action": "sts:AssumeRole"}]})


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _drop_versioned(s3, bucket: str) -> None:
    """Delete every version and delete marker in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str) -> None:
    iam.delete_role_policy(RoleName=role, PolicyName="replicate")
    iam.delete_role(RoleName=role)


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    create = {"Bucket": name}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=name: _drop_versioned(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _until(read, done, what: str, budget_s: float = 600.0):
    """Poll ``read`` until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _denied_retry(call):
    """Run ``call``, retrying AccessDenied while IAM propagates; at most 8 attempts with backoff."""
    pause = 1.0
    for _ in range(7):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    return call()


def _await_role(ctx, role_arn: str, source: str) -> None:
    """Wait until the role can be assumed and its inline policy lists the source bucket."""
    sts = ctx.client("sts")
    creds = _denied_retry(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="usable-probe")[
        "Credentials"])
    as_role = ctx.client("s3", creds={"aws_access_key_id": creds["AccessKeyId"],
                                      "aws_secret_access_key": creds["SecretAccessKey"],
                                      "aws_session_token": creds["SessionToken"]})
    _denied_retry(lambda: as_role.list_objects_v2(Bucket=source, MaxKeys=1))


def _head_or_none(s3, bucket: str, key: str):
    try:
        return s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return None
        raise


def _tagset(s3, bucket: str, key: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data", "plane:control")
def run(ctx) -> None:
    """GetBucketReplication returns the rule PutBucketReplication set; an object under its prefix
    reaches the destination as a REPLICA of the same version with its tags, and a later
    PutObjectTagging on the source replaces the replica's tag set in place, adding no version.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws"

    role = ctx.unique_name("sim2real-repl-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_trust(ctx.account, partition),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: _drop_role(iam, r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "CreateRole returned an ARN that is not this account's role of that name")

    source = _bucket(ctx, s3, "sim2real-repl-src-")
    dest = _bucket(ctx, s3, "sim2real-repl-dst-")
    src_arn, dst_arn = f"arn:{partition}:s3:::{source}", f"arn:{partition}:s3:::{dest}"
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": src_arn},
            {"Effect": "Allow", "Action": ["s3:GetObjectVersionForReplication",
                                           "s3:GetObjectVersionAcl", "s3:GetObjectVersionTagging"],
             "Resource": f"{src_arn}/*"},
            {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateTags"],
             "Resource": f"{dst_arn}/*"}]}))
    iam.get_waiter("role_exists").wait(RoleName=role, WaiterConfig={"Delay": 1, "MaxAttempts": 30})
    _await_role(ctx, role_arn, source)

    rule = {"ID": "tagged-docs", "Priority": 1, "Filter": {"Prefix": "docs/"}, "Status": "Enabled",
            "DeleteMarkerReplication": {"Status": "Disabled"},
            "Destination": {"Bucket": dst_arn, "StorageClass": "STANDARD"}}
    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration={"Role": role_arn, "Rules": [rule]})
    conf = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    assert conf["Role"] == role_arn, "GetBucketReplication returned a role other than the one put"
    assert len(conf["Rules"]) == 1, f"GetBucketReplication returned {len(conf['Rules'])} rules, expected 1"
    got = conf["Rules"][0]
    for member in ("ID", "Priority", "Filter", "Status", "DeleteMarkerReplication"):
        assert got.get(member) == rule[member], f"rule member {member} read {got.get(member)!r}, put {rule[member]!r}"
    assert got["Destination"]["Bucket"] == dst_arn, "the rule's destination bucket did not read back"
    assert got["Destination"].get("StorageClass") == "STANDARD", (
        f"the rule's destination storage class read {got['Destination'].get('StorageClass')!r}")

    key = "docs/report.txt"
    put = s3.put_object(Bucket=source, Key=key, Body=b"quarterly figures", Tagging="stage=draft")
    _until(lambda: s3.head_object(Bucket=source, Key=key).get("ReplicationStatus"),
           lambda s: s == "COMPLETED", "source ReplicationStatus COMPLETED")

    replica = _until(lambda: _head_or_none(s3, dest, key), lambda h: h is not None, "the replica")
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy reports ReplicationStatus {replica.get('ReplicationStatus')!r}")
    assert replica["VersionId"] == put["VersionId"], "the replica does not carry the source version's id"
    first = _tagset(s3, dest, key)
    assert first == {"stage": "draft"}, f"the replica's tags are {first!r}, expected the upload's"

    later = {"stage": "final", "owner": "finance"}
    s3.put_object_tagging(Bucket=source, Key=key, Tagging={
        "TagSet": [{"Key": k, "Value": v} for k, v in later.items()]})
    synced = _until(lambda: _tagset(s3, dest, key), lambda t: t == later, "the replica's updated tag set")
    assert synced == later, f"the replica's tags are {synced!r}, expected {later!r}"
    assert s3.get_object(Bucket=dest, Key=key)["Body"].read() == b"quarterly figures", (
        "the replica's bytes differ from the source's")
    assert s3.head_object(Bucket=dest, Key=key)["VersionId"] == put["VersionId"], (
        "after the tag change the replica's current version is not the source version")
    versions = s3.list_object_versions(Bucket=dest, Prefix=key).get("Versions", [])
    assert [v["Key"] for v in versions] == [key], (
        f"the destination holds {len(versions)} versions under the key, expected exactly 1")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
