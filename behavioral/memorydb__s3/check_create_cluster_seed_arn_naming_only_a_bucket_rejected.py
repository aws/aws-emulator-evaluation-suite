"""create-cluster-seed-arn-naming-only-a-bucket-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-seed-arn-naming-only-a-bucket-rejected"
GROUP = "seeding"
SERVICES = ["memorydb", "s3"]

_NODE = "db.t4g.small"
_SEED = b"REDIS0011" + b"\xff" + b"\x00" * 8  # empty dataset: header, EOF opcode, no checksum


def _quiet_if_gone(action, *gone: str):
    """Cleanup wrapper: ``action`` either succeeds or answers one of the ``gone`` codes."""

    def wrapped() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return wrapped


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _clusters_named(mdb, name: str) -> list:
    found = []
    for page in mdb.get_paginator("describe_clusters").paginate():
        found.extend(c["Name"] for c in page["Clusters"] if c["Name"] == name)
    return found


def _purge_cluster(ctx, mdb, name: str) -> None:
    """Remove a cluster that a request expected to be refused created, and wait it out."""
    until = time.monotonic() + _cap(ctx, 1500.0)
    gap, asked = 2.0, False
    while True:
        try:
            now = mdb.describe_clusters(ClusterName=name)["Clusters"][0]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFoundFault":
                return
            raise
        if not asked and now not in ("creating", "deleting"):
            mdb.delete_cluster(ClusterName=name)
            asked = True
        if time.monotonic() > until:
            raise AssertionError(f"cluster {name} remained {now!r} through its cleanup")
        time.sleep(gap)
        gap = min(gap * 2, 30.0)


def _create_refused(ctx, mdb, args: dict) -> tuple[str, str]:
    """CreateCluster's error code and message; a create that goes through is purged and fails."""
    try:
        out = mdb.create_cluster(**args)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda n=args["ClusterName"]: _purge_cluster(ctx, mdb, n))
    raise AssertionError(f"CreateCluster went through with status {out['Cluster']['Status']!r}")


def _clear(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for item in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A seed ARN must name an S3 object: the ARN of an existing bucket alone is refused with
    InvalidParameterValueException quoting that ARN and no cluster appears, while the ARN of an
    object in that bucket passes the seed step and the request fails only on its ACL.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/snapshots-seeding-redis.html
    Reference: https://docs.aws.amazon.com/memorydb/latest/APIReference/API_CreateCluster.html
    """
    mdb, s3 = ctx.client("memorydb"), ctx.client("s3")
    net = ctx.network()
    root = ctx.unique_name("sim2real-xsvc-mdbb-").lower()
    marks = [{"Key": "sim2real", "Value": CHECK}]

    bucket = root
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_quiet_if_gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_quiet_if_gone(lambda: _clear(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": marks})
    key = "dumps/data.rdb"
    s3.put_object(Bucket=bucket, Key=key, Body=_SEED)
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == len(_SEED), f"seed object holds {head['ContentLength']!r} bytes"

    subnets = root + "-net"
    mdb.create_subnet_group(SubnetGroupName=subnets, SubnetIds=net.subnet_ids,
                            Description="sim2real seed arn form", Tags=marks)
    ctx.on_cleanup(_quiet_if_gone(lambda: mdb.delete_subnet_group(SubnetGroupName=subnets),
                                  "SubnetGroupNotFoundFault"))
    acl = root + "-acl"
    acl_arn = mdb.create_acl(ACLName=acl, Tags=marks)["ACL"]["ARN"]
    ctx.on_cleanup(_quiet_if_gone(lambda: mdb.delete_acl(ACLName=acl), "ACLNotFoundFault"))
    shape = re.fullmatch(
        rf"arn:([^:]+):memorydb:{re.escape(ctx.region)}:{ctx.account}:acl/{re.escape(acl)}", acl_arn)
    assert shape, f"CreateACL returned an ARN of an unexpected form: {acl_arn!r}"
    partition = shape.group(1)
    until = time.monotonic() + _cap(ctx, 300.0)
    acl_state = mdb.describe_acls(ACLName=acl)["ACLs"][0]["Status"]
    while acl_state != "active" and time.monotonic() < until:
        time.sleep(2)
        acl_state = mdb.describe_acls(ACLName=acl)["ACLs"][0]["Status"]
    assert acl_state == "active", f"ACL {acl} reached {acl_state!r}, not 'active'"

    target = root + "-c"
    common = {
        "ClusterName": target, "NodeType": _NODE, "NumShards": 1, "NumReplicasPerShard": 0,
        "SubnetGroupName": subnets, "SecurityGroupIds": [net.security_group_id],
        "SnapshotRetentionLimit": 0, "Tags": marks,
    }
    bucket_arn = f"arn:{partition}:s3:::{bucket}"

    code, said = _create_refused(ctx, mdb, {**common, "ACLName": acl, "SnapshotArns": [bucket_arn]})
    assert code == "InvalidParameterValueException", f"a bucket-only seed ARN gave {code!r}"
    wanted = f"Must specify an object path for the S3 ARN: {bucket_arn}"
    assert said == wanted, f"a bucket-only seed ARN was refused with {said!r}, expected {wanted!r}"
    assert _clusters_named(mdb, target) == [], f"cluster {target} is listed after a refused create"

    # An ACL name never created makes the step after seed resolution refuse, which shows the
    # object ARN is accepted without a cluster being made.
    no_acl = root + "-missing"
    code, said = _create_refused(
        ctx, mdb, {**common, "ACLName": no_acl, "SnapshotArns": [f"{bucket_arn}/{key}"]})
    assert (code, said) == ("ACLNotFoundFault", f"ACL {no_acl} not found"), (
        f"the object ARN in the same bucket answered {code!r} {said!r}")
    assert _clusters_named(mdb, target) == [], f"cluster {target} is listed after refused creates"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
