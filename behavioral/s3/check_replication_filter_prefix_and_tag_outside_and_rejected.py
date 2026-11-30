"""replication-filter-prefix-and-tag-outside-and-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-filter-prefix-and-tag-outside-and-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_TAG = {"Key": "sim2real", "Value": "replication-filter-union"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {out!r}")


def _versioned_bucket(ctx, s3, stem: str) -> str:
    """A tagged, versioned bucket whose every version is deleted with it."""
    name = ctx.unique_name(stem).lower()
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _empty_and_delete(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every version and marker, then the bucket; NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _replication_role(ctx, source: str, destination: str) -> str:
    """A role S3 may assume to replicate ``source`` into ``destination``, with an inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-repl-role")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": _TAG["Key"], "Value": _TAG["Value"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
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
             "Resource": f"arn:aws:s3:::{destination}/*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    return arn


def _delete_role(iam, name: str) -> None:
    """Remove the inline policy, then the role; only NoSuchEntity means it is gone."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _configuration(role_arn: str, destination: str) -> dict:
    return {
        "Role": role_arn,
        "Rules": [{
            "ID": "tenant-logs",
            "Priority": 1,
            "Status": "Enabled",
            "Filter": {"And": {"Prefix": "logs/", "Tags": [{"Key": "tier", "Value": "gold"}]}},
            "DeleteMarkerReplication": {"Status": "Disabled"},
            "Destination": {"Bucket": f"arn:aws:s3:::{destination}"},
        }],
    }


def _put_until_role_visible(ctx, s3, bucket: str, config: dict) -> None:
    """PutBucketReplication, retried while a just-created role has not yet propagated."""
    deadline = time.monotonic() + max(20.0, min(90.0, ctx.time_left() - 60))
    for attempt in range(10):
        try:
            s3.put_bucket_replication(Bucket=bucket, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() > deadline:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("PutBucketReplication still refused after 10 attempts")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A replication Filter names exactly one Prefix, Tag or And: a Prefix beside a Tag without an
    And wrapper is refused and stores nothing, while the same pair wrapped in And is stored."""
    s3 = ctx.client("s3")
    source = _versioned_bucket(ctx, s3, "sim2real-repl-src")
    destination = _versioned_bucket(ctx, s3, "sim2real-repl-dst")
    role_arn = _replication_role(ctx, source, destination)
    config = _configuration(role_arn, destination)
    bare = json.loads(json.dumps(config))
    bare["Rules"][0]["Filter"] = {"Prefix": "logs/", "Tag": {"Key": "tier", "Value": "gold"}}

    expected = (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    )
    got = _refusal(lambda: s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=bare))
    assert got == expected, f"Prefix and Tag outside And: expected {expected!r}, got {got!r}"

    absent = _refusal(lambda: s3.get_bucket_replication(Bucket=source))
    assert absent == (
        "ReplicationConfigurationNotFoundError", "The replication configuration was not found"
    ), f"after the refused put, GetBucketReplication answered {absent!r}"

    # The legal neighbour: the same prefix and tag wrapped in And are stored.
    _put_until_role_visible(ctx, s3, source, config)
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert len(rules) == 1, f"expected one stored rule, got {rules!r}"
    stored_filter = rules[0]["Filter"]
    assert set(stored_filter) == {"And"}, f"stored filter keys {sorted(stored_filter)!r}"
    assert stored_filter["And"] == {"Prefix": "logs/", "Tags": [{"Key": "tier", "Value": "gold"}]}, (
        f"stored And filter {stored_filter['And']!r}"
    )

    # Refused again over a stored rule, the unwrapped pair leaves that rule as it was.
    again = _refusal(lambda: s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=bare))
    assert again == expected, f"Prefix and Tag outside And on a configured bucket: {again!r}"
    after = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert after == rules, f"the refused put changed the stored rules to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
