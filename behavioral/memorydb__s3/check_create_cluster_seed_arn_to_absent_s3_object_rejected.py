"""create-cluster-seed-arn-to-absent-s3-object-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-seed-arn-to-absent-s3-object-rejected"
GROUP = "snapshot-seeding"
SERVICES = ["memorydb", "s3"]


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused ``call``; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _until_code(call, want: str, attempts: int = 8) -> tuple[str, str]:
    """Repeat the refused ``call`` until its code is ``want``, bounded; returns the last answer."""
    got = _refusal(call)
    for _ in range(attempts):
        if got[0] == want:
            break
        time.sleep(2)  # an object write may take a moment to reach the seeding lookup
        got = _refusal(call)
    return got


def _ignoring(undo, *gone: str):
    """Cleanup that runs ``undo`` and treats only the ``gone`` codes as already deleted."""

    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object the bucket holds, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster refuses a seed ARN whose S3 object does not exist, naming bucket and key, and
    stops refusing it once the object is uploaded and again once it is deleted.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/snapshots-seeding-redis.html
    """
    mdb = ctx.client("memorydb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-seed-").lower()
    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    # The ACL is never created, so no request below can start a cluster.
    acl = ctx.unique_name("sim2real-xsvc-acl-").lower()
    assert _refusal(lambda: mdb.describe_acls(ACLName=acl)) == ("ACLNotFoundFault", f"ACL {acl} not found"), (
        f"ACL {acl} unexpectedly answers a describe"
    )
    cluster = ctx.unique_name("sim2real-xsvc-c-").lower()
    ctx.on_cleanup(_ignoring(lambda: mdb.delete_cluster(ClusterName=cluster), "ClusterNotFoundFault"))

    def create(key: str):
        return lambda: mdb.create_cluster(
            ClusterName=cluster, NodeType="db.t4g.small", ACLName=acl, NumShards=1,
            NumReplicasPerShard=0, SnapshotArns=[f"arn:aws:s3:::{bucket}/{key}"],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    passed_s3 = ("ACLNotFoundFault", f"ACL {acl} not found")
    present = "seed/present.rdb"
    s3.put_object(Bucket=bucket, Key=present, Body=b"REDIS0011")
    got = _until_code(create(present), "ACLNotFoundFault")
    assert got == passed_s3, f"a seed ARN to an existing object was refused with {got!r}"

    absent = "seed/absent.rdb"
    missing = ("InvalidParameterValueException", f"Object or bucket does not exist for S3 object: {bucket}/{absent}")
    got = _refusal(create(absent))
    assert got == missing, f"a seed ARN to a missing object gave {got!r}, expected {missing!r}"
    gone = _refusal(lambda: mdb.describe_clusters(ClusterName=cluster))
    assert gone == ("ClusterNotFoundFault", f"Cluster {cluster} not found."), (
        f"the refused create left a cluster behind: {gone!r}"
    )

    s3.put_object(Bucket=bucket, Key=absent, Body=b"REDIS0011")
    got = _until_code(create(absent), "ACLNotFoundFault")
    assert got == passed_s3, f"after the upload the same seed ARN gave {got!r}, expected {passed_s3!r}"

    s3.delete_object(Bucket=bucket, Key=absent)
    got = _until_code(create(absent), "InvalidParameterValueException")
    assert got == missing, f"after the object was deleted the seed ARN gave {got!r}, expected {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
