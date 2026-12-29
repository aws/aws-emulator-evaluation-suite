"""create-cluster-seed-arns-with-one-absent-object-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-seed-arns-with-one-absent-object-rejected"
GROUP = "snapshot-seeding"
SERVICES = ["memorydb", "s3"]


def _answer(call) -> tuple[str, str]:
    """Code and message of the refusal ``call`` gets; an accepted call raises."""
    try:
        out = call()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code", ""), e.get("Message", "")
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the request should have been refused but returned {out!r}")


def _answer_once(call, want: tuple[str, str], rounds: int = 8) -> tuple[str, str]:
    """``_answer`` repeated, at most ``rounds`` more times, until it equals ``want``."""
    got = _answer(call)
    while got != want and rounds:
        rounds -= 1
        time.sleep(2)  # an object change may take a moment to reach the seeding lookup
        got = _answer(call)
    return got


def _purge(s3, bucket: str) -> None:
    """Delete the objects of ``bucket`` and then the bucket itself."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for o in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=o["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With several seed ARNs, CreateCluster checks every S3 object and its refusal names exactly
    the one that is missing, whichever position it holds and whichever object that is.

    Reference: https://docs.aws.amazon.com/memorydb/latest/APIReference/API_CreateCluster.html
    """
    mdb = ctx.client("memorydb")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-multi-").lower()
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(lambda: _purge(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    acl = ctx.unique_name("sim2real-xsvc-acl-").lower()
    beyond_s3 = ("ACLNotFoundFault", f"ACL {acl} not found")
    assert _answer(lambda: mdb.describe_acls(ACLName=acl)) == beyond_s3, f"ACL {acl} exists"
    name = ctx.unique_name("sim2real-xsvc-c-").lower()

    def drop_cluster() -> None:
        try:
            mdb.delete_cluster(ClusterName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ClusterNotFoundFault":
                raise

    ctx.on_cleanup(drop_cluster)

    def seeded(*keys: str):
        return lambda: mdb.create_cluster(
            ClusterName=name, NodeType="db.t4g.small", ACLName=acl, NumShards=1,
            NumReplicasPerShard=0, SnapshotArns=[f"arn:aws:s3:::{bucket}/{k}" for k in keys],
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    def missing(key: str) -> tuple[str, str]:
        return ("InvalidParameterValueException", f"Object or bucket does not exist for S3 object: {bucket}/{key}")

    first, second = "part/one.rdb", "part/two.rdb"
    s3.put_object(Bucket=bucket, Key=first, Body=b"REDIS0011")
    got = _answer_once(seeded(first), beyond_s3)
    assert got == beyond_s3, f"a lone existing seed object was refused with {got!r}"

    got = _answer(seeded(first, second))
    assert got == missing(second), f"[present, absent] gave {got!r}, expected {missing(second)!r}"
    got = _answer(seeded(second, first))
    assert got == missing(second), f"[absent, present] gave {got!r}, expected {missing(second)!r}"
    left = _answer(lambda: mdb.describe_clusters(ClusterName=name))
    assert left == ("ClusterNotFoundFault", f"Cluster {name} not found."), f"refused create left {left!r}"

    s3.put_object(Bucket=bucket, Key=second, Body=b"REDIS0011")
    got = _answer_once(seeded(first, second), beyond_s3)
    assert got == beyond_s3, f"with both objects present the seed list gave {got!r}"

    s3.delete_object(Bucket=bucket, Key=first)
    got = _answer_once(seeded(first, second), missing(first))
    assert got == missing(first), f"after the first object was deleted the list gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
