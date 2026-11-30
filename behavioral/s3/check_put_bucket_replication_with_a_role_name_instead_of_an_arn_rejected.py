"""put-bucket-replication-with-a-role-name-instead-of-an-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-bucket-replication-with-a-role-name-instead-of-an-arn-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_BAD_ROLE = ("InvalidArgument", "Invalid Role specified in replication configuration")
_NOT_CONFIGURED = ("ReplicationConfigurationNotFoundError", "The replication configuration was not found")


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _versioned_bucket(ctx, s3, name: str) -> str:
    params = {"Bucket": name}
    # us-east-1 takes no LocationConstraint; every other Region requires its own.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _replication_role(ctx, iam, src: str, dst: str) -> tuple:
    """A role S3 may assume, allowed to read ``src`` and replicate into ``dst``; (name, arn)."""
    name = ctx.unique_name("sim2real-repl-role")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": f"arn:aws:s3:::{src}"},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"arn:aws:s3:::{src}/*"},
            {"Effect": "Allow",
             "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"arn:aws:s3:::{dst}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"), "NoSuchEntity"))
    return name, arn


def _config(role: str, dst: str) -> dict:
    return {
        "Role": role,
        "Rules": [{
            "ID": "all-objects", "Priority": 1, "Status": "Enabled", "Filter": {"Prefix": ""},
            "DeleteMarkerReplication": {"Status": "Disabled"},
            "Destination": {"Bucket": f"arn:aws:s3:::{dst}"},
        }],
    }


def _put_once_role_is_visible(ctx, s3, src: str, config: dict) -> None:
    """PutBucketReplication with a freshly created role, retried while IAM propagates it."""
    deadline = time.monotonic() + max(20.0, min(90.0, _time_left(ctx) - 60.0))
    delay = 2.0
    for _ in range(10):
        try:
            s3.put_bucket_replication(Bucket=src, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("PutBucketReplication never accepted the new role within 10 attempts")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketReplication refuses a Role given as a bare role name rather than an IAM role ARN,
    storing nothing; the same configuration naming the role's ARN is stored and read back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ReplicationConfiguration.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    src = ctx.unique_name("sim2real-repl-src")
    dst = ctx.unique_name("sim2real-repl-dst")
    # The role is created first so its teardown runs after the buckets that name it are gone.
    role_name, role_arn = _replication_role(ctx, iam, src, dst)
    _versioned_bucket(ctx, s3, src)
    _versioned_bucket(ctx, s3, dst)

    got = _refusal(lambda: s3.put_bucket_replication(
        Bucket=src, ReplicationConfiguration=_config(role_name, dst)))
    assert got == _BAD_ROLE, f"a bare role name as Role gave {got!r}; expected {_BAD_ROLE!r}"

    got = _refusal(lambda: s3.get_bucket_replication(Bucket=src))
    assert got == _NOT_CONFIGURED, (
        f"after the refused put, GetBucketReplication gave {got!r}; expected {_NOT_CONFIGURED!r}"
    )

    _put_once_role_is_visible(ctx, s3, src, _config(role_arn, dst))
    stored = s3.get_bucket_replication(Bucket=src)["ReplicationConfiguration"]
    assert stored["Role"] == role_arn, (
        f"the stored Role was {stored['Role']!r}; expected the role's ARN"
    )
    dests = [r["Destination"]["Bucket"] for r in stored["Rules"]]
    assert dests == [f"arn:aws:s3:::{dst}"], f"stored destinations {dests!r}; expected the one bucket"

    got = _refusal(lambda: s3.put_bucket_replication(
        Bucket=src, ReplicationConfiguration=_config(role_name, dst)))
    assert got == _BAD_ROLE, f"replacing with a bare role name gave {got!r}; expected {_BAD_ROLE!r}"
    kept = s3.get_bucket_replication(Bucket=src)["ReplicationConfiguration"]
    assert kept["Role"] == role_arn, (
        f"the refused replacement changed the stored Role to {kept['Role']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
