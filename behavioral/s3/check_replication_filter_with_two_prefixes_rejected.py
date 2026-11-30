"""replication-filter-with-two-prefixes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-filter-with-two-prefixes-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_TAG = {"Key": "sim2real", "Value": "replication-filter-prefix"}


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


def _put_with_second_prefix(s3, bucket: str, config: dict):
    """PutBucketReplication whose And filter carries a second Prefix element, which no SDK
    shape can express, so the serialized body is extended before it is checksummed and signed."""
    def add_prefix(params, **_):
        body = params["body"]
        original = b"<Prefix>logs/</Prefix>"
        assert body.count(original) == 1, f"serialized body lacks one prefix element: {body!r}"
        params["body"] = body.replace(original, original + b"<Prefix>audit/</Prefix>")

    event = "before-call.s3.PutBucketReplication"
    s3.meta.events.register(event, add_prefix)
    try:
        return _refusal(lambda: s3.put_bucket_replication(
            Bucket=bucket, ReplicationConfiguration=config))
    finally:
        s3.meta.events.unregister(event, add_prefix)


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
    """A replication rule filter holds one key prefix: an And filter with two Prefix elements is
    refused and stores nothing, while the same rule with one prefix and a tag is stored."""
    s3 = ctx.client("s3")
    source = _versioned_bucket(ctx, s3, "sim2real-repl-src")
    destination = _versioned_bucket(ctx, s3, "sim2real-repl-dst")
    role_arn = _replication_role(ctx, source, destination)
    config = _configuration(role_arn, destination)

    got = _put_with_second_prefix(s3, source, config)
    expected = ("InvalidRequest", "An And operator may only contain one 'Prefix'.")
    assert got == expected, f"two-prefix And filter: expected {expected!r}, got {got!r}"

    absent = _refusal(lambda: s3.get_bucket_replication(Bucket=source))
    assert absent[0] == "ReplicationConfigurationNotFoundError", (
        f"after the refused put, GetBucketReplication answered {absent!r}"
    )
    assert absent[1] == "The replication configuration was not found", (
        f"after the refused put, GetBucketReplication answered {absent!r}"
    )

    # The legal neighbour: the identical rule with its single prefix is stored.
    _put_until_role_visible(ctx, s3, source, config)
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    rules = stored["Rules"]
    assert [r["ID"] for r in rules] == ["tenant-logs"], f"stored rule ids {rules!r}"
    and_filter = rules[0]["Filter"]["And"]
    assert and_filter.get("Prefix") == "logs/", f"stored And filter {and_filter!r}"
    assert and_filter.get("Tags") == [{"Key": "tier", "Value": "gold"}], (
        f"stored And filter {and_filter!r}"
    )
    assert stored["Role"] == role_arn, "the stored rule names a different role than was put"

    # A second two-prefix put on a configured bucket is refused and leaves the rule as it was.
    again = _put_with_second_prefix(s3, source, config)
    assert again == expected, f"two-prefix And filter on a configured bucket: {again!r}"
    after = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert after == rules, f"the refused put changed the stored rules to {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
