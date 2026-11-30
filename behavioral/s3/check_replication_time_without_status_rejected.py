"""replication-time-without-status-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-time-without-status-rejected"
GROUP = "replication"
SERVICES = ["s3"]


def _gone(fn, *codes: str):
    """Run a delete, treating only the resource's own not-found codes as already done."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _empty_and_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, name))
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _replication_role(ctx, iam, source: str, target: str) -> str:
    """A role S3 may assume to copy ``source`` into ``target``, with an inline policy."""
    name = ctx.unique_name("sim2real-rtcrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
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
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(lambda: _gone(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"), "NoSuchEntity"))
    return arn


def _rule(rule_id: str, target: str, replication_time: dict) -> dict:
    return {
        "ID": rule_id,
        "Priority": 1,
        "Status": "Enabled",
        "Filter": {"Prefix": f"{rule_id}/"},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {
            "Bucket": f"arn:aws:s3:::{target}",
            "ReplicationTime": replication_time,
            "Metrics": {"Status": "Enabled", "EventThreshold": {"Minutes": 15}},
        },
    }


def _stored_rules(s3, bucket: str) -> list:
    return s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication rule whose ReplicationTime block omits Status is refused as MalformedXML,
    and the stored rule with a complete ReplicationTime stays the bucket's configuration.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
    """
    s3 = ctx.client("s3")
    # The request must reach S3 with the member absent, so the SDK's own check is off.
    raw = ctx.client("s3", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    source = _versioned_bucket(ctx, s3, "sim2real-rtcsrc-")
    target = _versioned_bucket(ctx, s3, "sim2real-rtcdst-")
    role = _replication_role(ctx, iam, source, target)

    complete = {"Status": "Enabled", "Time": {"Minutes": 15}}
    config = {"Role": role, "Rules": [_rule("complete", target, complete)]}
    # A new role can be refused until IAM has propagated it; retry that answer, bounded.
    deadline = time.monotonic() + max(10.0, min(90.0, ctx.time_left() - 120.0))
    for attempt in range(10):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _gone(
        lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))
    rules = _stored_rules(s3, source)
    assert [r["ID"] for r in rules] == ["complete"], f"stored rules are {rules!r}"
    stored_time = rules[0]["Destination"].get("ReplicationTime")
    assert stored_time == complete, f"the stored ReplicationTime is {stored_time!r}"

    broken = {"Role": role, "Rules": [_rule("no-status", target, {"Time": {"Minutes": 15}})]}
    try:
        accepted = raw.put_bucket_replication(Bucket=source, ReplicationConfiguration=broken)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a ReplicationTime without Status was accepted: {accepted!r}")
    assert got == ("MalformedXML", "The XML you provided was not well-formed or did not validate "
                   "against our published schema"), (
        f"a ReplicationTime without Status answered {got!r}"
    )

    after = _stored_rules(s3, source)
    assert [r["ID"] for r in after] == ["complete"], (
        f"after the refusal the stored rules are {[r['ID'] for r in after]!r}"
    )
    assert after[0]["Destination"].get("ReplicationTime") == complete, (
        f"after the refusal the stored ReplicationTime is {after[0]['Destination']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
