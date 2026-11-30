"""replication-rule-id-with-non-ascii-characters-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rule-id-with-non-ascii-characters-rejected"
GROUP = "replication"
SERVICES = ["s3"]


def _refusal(fn):
    """The (Code, Message) a refused call raises; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix).lower()
    params: dict = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda n=name: _empty_and_delete(s3, n))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _empty_and_delete(s3, name: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=name, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _replication_role(ctx, iam, source: str, dest: str) -> str:
    """A role S3 may assume, allowed only to read the source bucket and replicate into dest."""
    role = ctx.unique_name("sim2real-repl-id-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role))
    grants = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
                "Resource": f"arn:aws:s3:::{source}",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl"],
                "Resource": f"arn:aws:s3:::{source}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ReplicateObject", "s3:ReplicateDelete"],
                "Resource": f"arn:aws:s3:::{dest}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="replicate", PolicyDocument=json.dumps(grants))
    return arn


def _delete_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="replicate")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _config(role_arn: str, dest: str, rule_id: str) -> dict:
    return {
        "Role": role_arn,
        "Rules": [
            {
                "ID": rule_id,
                "Priority": 1,
                "Status": "Enabled",
                "Filter": {"Prefix": "docs/"},
                "DeleteMarkerReplication": {"Status": "Disabled"},
                "Destination": {"Bucket": f"arn:aws:s3:::{dest}"},
            }
        ],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketReplication refuses a rule ID with non-ASCII characters with InvalidArgument and
    keeps the stored configuration; the same ID spelled in ASCII is accepted and read back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = _versioned_bucket(ctx, s3, "sim2real-replid-src-")
    dest = _versioned_bucket(ctx, s3, "sim2real-replid-dst-")
    role_arn = _replication_role(ctx, iam, source, dest)

    # The legal neighbour: the same rule ID in plain ASCII is stored as sent.
    s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration=_config(role_arn, dest, "regle-archive-ete")
    )
    ctx.on_cleanup(lambda: s3.delete_bucket_replication(Bucket=source))
    rules = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    assert [r["ID"] for r in rules] == ["regle-archive-ete"], f"stored rule IDs are {rules!r}"

    # Accented letters in the rule ID: refused with InvalidArgument and the rule-ID message.
    got = _refusal(
        lambda: s3.put_bucket_replication(
            Bucket=source, ReplicationConfiguration=_config(role_arn, dest, "règle-archivé-été")
        )
    )
    assert got == (
        "InvalidArgument",
        "The specified replication rule Id is not valid. A rule Id must contain only ASCII "
        "characters and at least one non-whitespace character, and must not contain ASCII "
        "control characters.",
    ), (
        f"a non-ASCII rule ID was answered with {got!r}"
    )

    # The refused configuration replaced nothing: the ASCII rule is still the only one.
    after = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    assert [r["ID"] for r in after["Rules"]] == ["regle-archive-ete"], (
        f"after the refusal the stored rules are {after['Rules']!r}"
    )
    assert after["Role"] == role_arn, "after the refusal the stored role changed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
