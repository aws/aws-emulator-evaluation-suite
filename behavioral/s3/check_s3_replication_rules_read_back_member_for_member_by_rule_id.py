"""s3-replication-rules-read-back-member-for-member-by-rule-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-replication-rules-read-back-member-for-member-by-rule-id"
GROUP = "replication"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
            if errors:
                raise RuntimeError(f"{len(errors)} object(s) survived DeleteObjects: {errors[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    params: dict = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=name: _empty_then_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _drop_role(iam, role: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName="replicate-within-pair")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetBucketReplication returns the role and, rule by rule, every filter, priority, status,
    delete-marker, replica-modification and destination member PutBucketReplication set.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    # The role is created first so its teardown runs after both buckets are gone.
    role = ctx.unique_name("sim2real-repl-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "s3.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]

    source = _versioned_bucket(ctx, s3, "sim2real-repl-src-")
    target = _versioned_bucket(ctx, s3, "sim2real-repl-dst-")
    source_arn = f"arn:{partition}:s3:::{source}"
    target_arn = f"arn:{partition}:s3:::{target}"
    iam.put_role_policy(RoleName=role, PolicyName="replicate-within-pair", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
             "Resource": source_arn},
            {"Effect": "Allow",
             "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                        "s3:GetObjectVersionTagging"],
             "Resource": f"{source_arn}/*"},
            {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
             "Resource": f"{target_arn}/*"},
        ],
    }))

    tagged_rule = {
        "ID": "ledger-to-infrequent",
        "Priority": 2,
        "Status": "Enabled",
        "Filter": {"And": {"Prefix": "ledger/", "Tags": [{"Key": "team", "Value": "ledger"}]}},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "SourceSelectionCriteria": {"ReplicaModifications": {"Status": "Enabled"}},
        "Destination": {"Bucket": target_arn, "StorageClass": "STANDARD_IA"},
    }
    prefix_rule = {
        "ID": "audit-paused",
        "Priority": 1,
        "Status": "Disabled",
        "Filter": {"Prefix": "audit/"},
        "DeleteMarkerReplication": {"Status": "Enabled"},
        "Destination": {"Bucket": target_arn, "StorageClass": "GLACIER_IR"},
    }
    config = {"Role": role_arn, "Rules": [tagged_rule, prefix_rule]}

    # A role created moments ago may not be usable by S3 yet; retry only that refusal, bounded.
    for attempt in range(8):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequest" or attempt == 7 or ctx.time_left() < 30:
                raise
            time.sleep(min(2 ** attempt, 8))

    got = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    assert got["Role"] == role_arn, "Role is not the ARN of the role the put named"
    by_id = {r["ID"]: r for r in got["Rules"]}
    assert sorted(by_id) == ["audit-paused", "ledger-to-infrequent"], f"rule ids read back as {sorted(by_id)!r}"

    tagged = by_id["ledger-to-infrequent"]
    assert tagged["Priority"] == 2, f"Priority read back as {tagged.get('Priority')!r}"
    assert tagged["Status"] == "Enabled", f"Status read back as {tagged.get('Status')!r}"
    conj = tagged["Filter"]["And"]
    assert conj["Prefix"] == "ledger/", f"Filter.And.Prefix read back as {conj!r}"
    assert conj["Tags"] == [{"Key": "team", "Value": "ledger"}], f"Filter.And.Tags read back as {conj!r}"
    assert tagged["DeleteMarkerReplication"] == {"Status": "Disabled"}, (
        f"DeleteMarkerReplication read back as {tagged.get('DeleteMarkerReplication')!r}"
    )
    assert tagged["SourceSelectionCriteria"]["ReplicaModifications"] == {"Status": "Enabled"}, (
        f"SourceSelectionCriteria read back as {tagged.get('SourceSelectionCriteria')!r}"
    )
    assert tagged["Destination"]["Bucket"] == target_arn, "Destination.Bucket is not the target bucket's ARN"
    assert tagged["Destination"]["StorageClass"] == "STANDARD_IA", (
        f"Destination.StorageClass read back as {tagged['Destination'].get('StorageClass')!r}"
    )

    paused = by_id["audit-paused"]
    assert paused["Priority"] == 1, f"Priority read back as {paused.get('Priority')!r}"
    assert paused["Status"] == "Disabled", f"Status read back as {paused.get('Status')!r}"
    assert paused["Filter"] == {"Prefix": "audit/"}, f"Filter read back as {paused.get('Filter')!r}"
    assert paused["DeleteMarkerReplication"] == {"Status": "Enabled"}, (
        f"DeleteMarkerReplication read back as {paused.get('DeleteMarkerReplication')!r}"
    )
    assert paused["Destination"]["Bucket"] == target_arn, "Destination.Bucket is not the target bucket's ARN"
    assert paused["Destination"]["StorageClass"] == "GLACIER_IR", (
        f"Destination.StorageClass read back as {paused['Destination'].get('StorageClass')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
