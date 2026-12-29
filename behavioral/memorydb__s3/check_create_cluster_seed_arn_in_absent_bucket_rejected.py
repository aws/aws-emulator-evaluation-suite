"""create-cluster-seed-arn-in-absent-bucket-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-seed-arn-in-absent-bucket-rejected"
GROUP = "snapshot-seeding"
SERVICES = ["memorydb", "s3"]


def _refused(call) -> tuple[str, str]:
    """The error code and message ``call`` is refused with; raises when it is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the request was accepted: {answer!r}")


def _settled(call, code: str, tries: int = 8) -> tuple[str, str]:
    """Re-send the refused ``call`` a bounded number of times until it answers ``code``."""
    seen = _refused(call)
    while seen[0] != code and tries > 0:
        tries -= 1
        time.sleep(2)  # a new bucket or object may take a moment to reach the seeding lookup
        seen = _refused(call)
    return seen


def _bucket_status(s3, bucket: str) -> int:
    try:
        return s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _remove_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``; a bucket that is already gone is done."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _no_cluster(mdb, name: str):
    def undo() -> None:
        try:
            mdb.delete_cluster(ClusterName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundFault":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a seed ARN in a bucket that does not exist, keeps refusing it while
    the new bucket lacks the key, accepts it past S3 once the key is written, refuses it after.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/snapshots-seeding-redis.html
    """
    mdb = ctx.client("memorydb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-later-").lower()
    key = "rdb/backup.rdb"
    seed_arn = f"arn:aws:s3:::{bucket}/{key}"
    # Registered before the bucket exists, so a bucket made by any later step is removed.
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    acl = ctx.unique_name("sim2real-xsvc-acl-").lower()
    no_acl = ("ACLNotFoundFault", f"ACL {acl} not found")
    assert _refused(lambda: mdb.describe_acls(ACLName=acl)) == no_acl, f"ACL {acl} already exists"
    name = ctx.unique_name("sim2real-xsvc-c-").lower()
    ctx.on_cleanup(_no_cluster(mdb, name))

    def create():
        return mdb.create_cluster(
            ClusterName=name, NodeType="db.t4g.small", ACLName=acl, NumShards=1,
            NumReplicasPerShard=0, SnapshotArns=[seed_arn],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    status = _bucket_status(s3, bucket)
    assert status == 404, f"HeadBucket on the not-yet-created bucket answered {status!r}, expected 404"
    absent = ("InvalidParameterValueException", f"Object or bucket does not exist for S3 object: {bucket}/{key}")
    got = _refused(create)
    assert got == absent, f"a seed ARN in a missing bucket gave {got!r}, expected {absent!r}"
    left = _refused(lambda: mdb.describe_clusters(ClusterName=name))
    assert left == ("ClusterNotFoundFault", f"Cluster {name} not found."), f"refused create left {left!r}"

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    got = _refused(create)
    assert got == absent, f"an empty new bucket gave {got!r}, expected {absent!r}"

    s3.put_object(Bucket=bucket, Key=key, Body=b"REDIS0011")
    got = _settled(create, "ACLNotFoundFault")
    assert got == no_acl, f"once the key was written the seed ARN gave {got!r}, expected {no_acl!r}"

    _remove_bucket(s3, bucket)
    got = _settled(create, "InvalidParameterValueException")
    assert got == absent, f"after the bucket was deleted the seed ARN gave {got!r}, expected {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
