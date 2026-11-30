"""replica-storage-class-defaults-to-source-object-class."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-storage-class-defaults-to-source-object-class"
GROUP = "replication"
SERVICES = ["s3"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _gone_ok(fn, *codes):
    """A teardown that returns only on the listed not-found codes and raises anything else."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _purge(s3, bucket):
    """Delete every version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, name):
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_gone_ok(lambda: _purge(s3, name), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _replication_role(ctx, iam, source, target):
    """A role S3 assumes, with an inline policy granting exactly what replication needs."""
    role = ctx.unique_name("sim2real-srr-role-")
    created = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": "replica-storage-class"}],
    )
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{source}"},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"arn:aws:s3:::{source}/*"},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"arn:aws:s3:::{target}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="replicate"), "NoSuchEntity"))
    return created["Role"]["Arn"]


def _rule(rule_id, priority, prefix, destination):
    return {
        "ID": rule_id,
        "Priority": priority,
        "Status": "Enabled",
        "Filter": {"Prefix": prefix},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": destination,
    }


def _wait_completed(ctx, s3, bucket, key):
    """Poll the source object until its replication status reaches COMPLETED."""
    deadline = time.monotonic() + max(30.0, ctx.time_left() - 60.0)
    while True:
        status = s3.head_object(Bucket=bucket, Key=key).get("ReplicationStatus")
        if status == "COMPLETED":
            return
        assert status != "FAILED", f"replication of {key!r} reported FAILED"
        if time.monotonic() > deadline:
            raise AssertionError(f"{key!r} still had ReplicationStatus {status!r} at the deadline")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A replication rule with no destination StorageClass writes each replica in its source
    object's storage class, while a rule naming a StorageClass overrides it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_Destination.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-srr-src-")
    target = ctx.unique_name("sim2real-srr-dst-")
    # The role is registered first so its teardown runs after both buckets are gone.
    role_arn = _replication_role(ctx, iam, source, target)
    _versioned_bucket(ctx, s3, source)
    _versioned_bucket(ctx, s3, target)
    iam.get_waiter("role_exists").wait(RoleName=role_arn.rsplit("/", 1)[-1],
                                       WaiterConfig={"Delay": 2, "MaxAttempts": 15})
    # fixed-wait: IAM exposes no condition for a new role becoming assumable by S3, and an
    # object written before then would fail replication.
    time.sleep(15)

    s3.put_bucket_replication(Bucket=source, ReplicationConfiguration={
        "Role": role_arn,
        "Rules": [
            _rule("inherit", 1, "inherit/", {"Bucket": f"arn:aws:s3:::{target}"}),
            _rule("pinned", 2, "pinned/",
                  {"Bucket": f"arn:aws:s3:::{target}", "StorageClass": "ONEZONE_IA"}),
        ],
    })
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    inherit_dest = next(r["Destination"] for r in stored if r["ID"] == "inherit")
    assert "StorageClass" not in inherit_dest, (
        f"the rule written without a StorageClass reads back {inherit_dest!r}"
    )

    writes = {
        "inherit/infrequent.txt": "STANDARD_IA",
        "inherit/standard.txt": None,
        "pinned/standard.txt": None,
    }
    for key, storage_class in writes.items():
        extra = {"StorageClass": storage_class} if storage_class else {}
        s3.put_object(Bucket=source, Key=key, Body=f"payload of {key}".encode(), **extra)
    for key in writes:
        _wait_completed(ctx, s3, source, key)

    expected = {
        "inherit/infrequent.txt": "STANDARD_IA",
        "inherit/standard.txt": "STANDARD",
        "pinned/standard.txt": "ONEZONE_IA",
    }
    seen = {}
    for key in writes:
        head = s3.head_object(Bucket=target, Key=key)
        assert head.get("ReplicationStatus") == "REPLICA", (
            f"{key!r} in the destination has ReplicationStatus {head.get('ReplicationStatus')!r}"
        )
        seen[key] = head.get("StorageClass", "STANDARD")
        body = s3.get_object(Bucket=target, Key=key)["Body"].read()
        assert body == f"payload of {key}".encode(), f"replica {key!r} holds {body!r}"
    assert seen == expected, f"replica storage classes were {seen!r}, expected {expected!r}"

    listed = {
        o["Key"]: o.get("StorageClass")
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=target)
        for o in page.get("Contents", [])
    }
    assert listed == expected, f"ListObjectsV2 on the destination reported {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
