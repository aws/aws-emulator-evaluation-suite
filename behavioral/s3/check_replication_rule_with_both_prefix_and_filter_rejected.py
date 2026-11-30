"""replication-rule-with-both-prefix-and-filter-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rule-with-both-prefix-and-filter-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _ignore_missing(undo, *codes):
    """Run ``undo``; only the listed not-found codes count as already gone."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return go


def _wipe_bucket(s3, bucket: str) -> None:
    """Remove every version and delete marker in ``bucket``, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _wipe_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _replication_role(ctx, iam, source: str, dest: str) -> str:
    """A role S3 assumes, allowed only the replication actions on these two buckets."""
    role = ctx.unique_name("sim2real-mixrep-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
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
             "Resource": f"arn:aws:s3:::{dest}/*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="replicate"), "NoSuchEntity"))
    iam.get_waiter("role_exists").wait(RoleName=role, WaiterConfig={"Delay": 1, "MaxAttempts": 30})
    return arn


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _no_replication(s3, bucket: str) -> None:
    got = _refusal(lambda: s3.get_bucket_replication(Bucket=bucket))
    assert got == ("ReplicationConfigurationNotFoundError",
                   "The replication configuration was not found"), (
        f"a refused put left a replication configuration behind: {got!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication rule that mixes the V1 rule-level Prefix with a V2 Filter is refused and stores
    nothing, while the same rule in either single form alone is accepted and reads back as sent.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = _versioned_bucket(ctx, s3, "sim2real-mixsrc-")
    dest = _versioned_bucket(ctx, s3, "sim2real-mixdst-")
    role_arn = _replication_role(ctx, iam, source, dest)
    target = {"Bucket": f"arn:aws:s3:::{dest}"}
    ctx.on_cleanup(_ignore_missing(lambda: s3.delete_bucket_replication(Bucket=source),
                                   "NoSuchBucket"))

    mixed = {"ID": "mixed", "Prefix": "logs/", "Filter": {"Prefix": "logs/"}, "Priority": 1,
             "DeleteMarkerReplication": {"Status": "Disabled"}, "Status": "Enabled",
             "Destination": target}
    got = _refusal(lambda: s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration={"Role": role_arn, "Rules": [mixed]}))
    assert got == (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    ), (
        f"a rule with both Prefix and Filter was refused with {got!r}")
    _no_replication(s3, source)

    v2 = {k: v for k, v in mixed.items() if k != "Prefix"}
    s3.put_bucket_replication(Bucket=source,
                              ReplicationConfiguration={"Role": role_arn, "Rules": [v2]})
    rule = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"][0]
    assert rule.get("Filter") == {"Prefix": "logs/"} and "Prefix" not in rule, (
        f"the Filter-only form read back as {rule!r}")

    v1 = {"ID": "mixed", "Prefix": "logs/", "Status": "Enabled", "Destination": target}
    s3.put_bucket_replication(Bucket=source,
                              ReplicationConfiguration={"Role": role_arn, "Rules": [v1]})
    rule = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"][0]
    assert rule.get("Prefix") == "logs/" and "Filter" not in rule, (
        f"the Prefix-only form read back as {rule!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
