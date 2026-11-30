"""replica-acl-set-directly-is-not-replicated-back-while-source-acl-updates-replicate."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replica-acl-set-directly-is-not-replicated-back-while-source-acl-updates-replicate"
GROUP = "replication-acl"
SERVICES = ["s3"]

_KEY = "ledger/entry.txt"
_BODY = b"replicated entry\n"


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left - 90.0))


def _purge(s3, bucket: str) -> None:
    """Wait out any in-flight replication of the bucket's versions, then delete them and it."""
    try:
        versions = []
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            versions += [(v["Key"], v["VersionId"]) for v in page.get("Versions") or []]
            versions += [(m["Key"], m["VersionId"]) for m in page.get("DeleteMarkers") or []]
        deadline = time.monotonic() + 40
        for key, vid in versions:
            while True:
                try:
                    status = s3.head_object(Bucket=bucket, Key=key, VersionId=vid).get(
                        "ReplicationStatus"
                    )
                except ClientError as exc:
                    if exc.response["Error"]["Code"] in ("404", "NoSuchKey", "NoSuchBucket"):
                        break
                    raise
                if status != "PENDING" or time.monotonic() > deadline:
                    break
                time.sleep(2)
        for key, vid in versions:
            s3.delete_object(Bucket=bucket, Key=key, VersionId=vid)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_replication(s3, bucket: str) -> None:
    try:
        s3.delete_bucket_replication(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _role(ctx, iam, source: str, dest: str) -> str:
    """The replication role: S3 assumes it, and so may this account, to observe it is usable."""
    name = ctx.unique_name("sim2real-repl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "s3.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            },
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def delete_role() -> None:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(delete_role)
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
                "Resource": f"arn:aws:s3:::{source}",
            },
            {
                "Effect": "Allow",
                "Action": [
                    "s3:GetObjectVersionForReplication",
                    "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging",
                ],
                "Resource": f"arn:aws:s3:::{source}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
                "Resource": f"arn:aws:s3:::{dest}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    return arn


def _await_role(ctx, role_arn: str, source: str) -> None:
    """Block until a session of the role can read the replication configuration it serves."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + _budget(ctx, 120.0)
    delay = 1.0
    for _attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="readiness")["Credentials"]
            ctx.client(
                "s3",
                creds={
                    "aws_access_key_id": creds["AccessKeyId"],
                    "aws_secret_access_key": creds["SecretAccessKey"],
                    "aws_session_token": creds["SessionToken"],
                },
            ).get_bucket_replication(Bucket=source)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("AccessDenied", "AccessDeniedException"):
                raise
        if time.monotonic() > deadline:
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("the replication role never became usable by an assumed session")


def _grants(s3, bucket: str, version: str) -> list[tuple[str, str]]:
    acl = s3.get_object_acl(Bucket=bucket, Key=_KEY, VersionId=version)
    return sorted(
        (g["Grantee"].get("ID", g["Grantee"].get("URI", "")), g["Permission"])
        for g in acl["Grants"]
    )


def _set_grants(s3, bucket: str, version: str, owner: str, permissions: list[str]) -> None:
    s3.put_object_acl(
        Bucket=bucket,
        Key=_KEY,
        VersionId=version,
        AccessControlPolicy={
            "Owner": {"ID": owner},
            "Grants": [
                {"Grantee": {"Type": "CanonicalUser", "ID": owner}, "Permission": p}
                for p in permissions
            ],
        },
    )


def _until(ctx, probe, done, what: str, cap: float):
    deadline = time.monotonic() + _budget(ctx, cap)
    last = probe()
    while not done(last):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {last!r}")
        time.sleep(2)
        last = probe()
    return last


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Same-account replication copies a source ACL update onto the replica, while an ACL the
    replica owner sets on the replica itself takes effect there and never reaches the source.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-what-is-isnot-replicated.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-rasrc-")
    dest = ctx.unique_name("sim2real-radst-")
    role_arn = _role(ctx, iam, source, dest)

    for name in (dest, source):
        create = {"Bucket": name, "ObjectOwnership": "ObjectWriter"}
        if ctx.region != "us-east-1":
            create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**create)
        ctx.on_cleanup(lambda b=name: _purge(s3, b))
        s3.put_bucket_tagging(
            Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
        )
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    ctx.on_cleanup(lambda: _drop_replication(s3, source))
    s3.put_bucket_replication(
        Bucket=source,
        ReplicationConfiguration={
            "Role": role_arn,
            "Rules": [
                {
                    "ID": "all",
                    "Priority": 1,
                    "Status": "Enabled",
                    "Filter": {},
                    "DeleteMarkerReplication": {"Status": "Disabled"},
                    "Destination": {"Bucket": f"arn:aws:s3:::{dest}"},
                }
            ],
        },
    )
    _await_role(ctx, role_arn, source)

    version = s3.put_object(Bucket=source, Key=_KEY, Body=_BODY)["VersionId"]
    status = _until(
        ctx,
        lambda: s3.head_object(Bucket=source, Key=_KEY, VersionId=version).get("ReplicationStatus"),
        lambda s: s in ("COMPLETED", "FAILED"),
        "the source version reaching a terminal replication status",
        600.0,
    )
    assert status == "COMPLETED", f"the source version's replication ended {status!r}"
    replica = s3.head_object(Bucket=dest, Key=_KEY, VersionId=version)
    assert replica.get("ReplicationStatus") == "REPLICA", (
        f"the destination copy reports replication status {replica.get('ReplicationStatus')!r}"
    )
    assert s3.get_object(Bucket=dest, Key=_KEY, VersionId=version)["Body"].read() == _BODY

    owner = s3.get_object_acl(Bucket=source, Key=_KEY, VersionId=version)["Owner"]["ID"]
    assert _grants(s3, dest, version) == [(owner, "FULL_CONTROL")], (
        f"the replica should carry the source ACL; it has {_grants(s3, dest, version)!r}"
    )

    # A source ACL update replicates: measure how long it takes to reach the replica.
    started = time.monotonic()
    _set_grants(s3, source, version, owner, ["FULL_CONTROL", "READ_ACP"])
    from_source = sorted([(owner, "FULL_CONTROL"), (owner, "READ_ACP")])
    _until(
        ctx,
        lambda: _grants(s3, dest, version),
        lambda g: g == from_source,
        "the source ACL update reaching the replica",
        600.0,
    )
    latency = time.monotonic() - started

    # The replica owner changes the replica's ACL directly.
    _set_grants(s3, dest, version, owner, ["FULL_CONTROL", "WRITE_ACP"])
    on_replica = sorted([(owner, "FULL_CONTROL"), (owner, "WRITE_ACP")])
    assert _grants(s3, dest, version) == on_replica, (
        f"the replica's own ACL change did not take: {_grants(s3, dest, version)!r}"
    )
    assert s3.head_object(Bucket=dest, Key=_KEY, VersionId=version).get("ReplicationStatus") == (
        "REPLICA"
    ), "a direct ACL change must leave the replica a replica"

    # It must not flow back: hold the source ACL over three times the forward latency.
    window = min(max(10.0, 3 * latency), _budget(ctx, 300.0))
    deadline = time.monotonic() + window
    seen = []
    while time.monotonic() < deadline:
        grants = _grants(s3, source, version)
        if grants != from_source:
            seen.append(grants)
        time.sleep(2)
    assert seen == [], f"the source ACL changed after the replica's own update: {seen!r}"
    versions = [
        v["VersionId"]
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=source, Prefix=_KEY)
        for v in page.get("Versions") or []
    ]
    assert versions == [version], f"the source holds versions {len(versions)} where one was written"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
