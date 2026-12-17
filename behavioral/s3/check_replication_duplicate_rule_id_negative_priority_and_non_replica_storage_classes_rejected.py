"""replication-duplicate-rule-id-negative-priority-and-non-replica-storage-classes-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-duplicate-rule-id-negative-priority-and-non-replica-storage-classes-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_NOT_FOUND = ("ReplicationConfigurationNotFoundError", "The replication configuration was not found")
_MALFORMED = (
    "MalformedXML",
    "The XML you provided was not well-formed or did not validate against our published schema",
)


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        batch = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                 for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if batch:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _new_versioned_bucket(ctx, s3, prefix: str) -> str:
    bucket = ctx.unique_name(prefix)[:63].lower()
    args = {"Bucket": bucket}
    # CreateBucket in us-east-1 takes no LocationConstraint; every other Region needs one.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_LABEL]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _remove_role(iam, role: str, inline: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=inline)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _role_for(ctx, iam, source: str, target: str) -> str:
    """A role S3 can assume, allowed to read ``source`` and write replicas into ``target``."""
    role = ctx.unique_name("sim2real-rprio-")[:64]
    inline = "copy-between-own-buckets"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role, inline), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{role}", f"CreateRole returned the ARN {arn!r}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow", "Action": ["s3:ReplicateObject", "s3:ReplicateDelete"],
         "Resource": f"arn:aws:s3:::{target}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=inline, PolicyDocument=json.dumps(grants))
    return arn


def _rule(rule_id: str, priority: int, prefix: str, target: str, storage: str | None = None) -> dict:
    dest = {"Bucket": f"arn:aws:s3:::{target}"}
    if storage is not None:
        dest["StorageClass"] = storage
    return {"ID": rule_id, "Priority": priority, "Status": "Enabled", "Filter": {"Prefix": prefix},
            "DeleteMarkerReplication": {"Status": "Disabled"}, "Destination": dest}


def _until_accepted(ctx, put) -> None:
    """``put()`` once the new role is usable by S3; IAM propagation has no readable condition."""
    deadline = time.monotonic() + max(10.0, min(90.0, (ctx.time_left() or 300.0) - 120.0))
    for attempt in range(10):
        try:
            put()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("InvalidArgument", "AccessDenied"):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * (attempt + 1), 10.0))


def _until_gone(ctx, s3, bucket: str) -> tuple[str, str]:
    """GetBucketReplication's refusal once the deleted configuration no longer reads back."""
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 300.0) - 120.0))
    while True:
        try:
            s3.get_bucket_replication(Bucket=bucket)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError("the deleted replication configuration still reads back")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutBucketReplication refuses two rules sharing an ID, a Priority of -1 and an OUTPOSTS or
    EXPRESS_ONEZONE destination class, storing nothing; distinct IDs, Priority 0 and STANDARD_IA
    are accepted and read back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = _new_versioned_bucket(ctx, s3, "sim2real-rprio-src-")
    target = _new_versioned_bucket(ctx, s3, "sim2real-rprio-dst-")
    role_arn = _role_for(ctx, iam, source, target)

    def put(rules: list):
        return s3.put_bucket_replication(
            Bucket=source, ReplicationConfiguration={"Role": role_arn, "Rules": rules})

    # The legal neighbours together: distinct IDs, the lowest Priority, a replica storage class.
    legal = [_rule("alpha", 0, "left/", target, "STANDARD_IA"), _rule("beta", 1, "right/", target)]
    _until_accepted(ctx, lambda: put(legal))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_replication(Bucket=source), "NoSuchBucket"))
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]
    by_id = {r["ID"]: r for r in stored["Rules"]}
    assert sorted(by_id) == ["alpha", "beta"], f"the stored rule IDs were {sorted(by_id)!r}"
    assert by_id["alpha"]["Priority"] == 0, f"rule alpha stored Priority {by_id['alpha']!r}"
    assert by_id["alpha"]["Destination"].get("StorageClass") == "STANDARD_IA", (
        f"rule alpha stored Destination {by_id['alpha']['Destination']!r}"
    )

    s3.delete_bucket_replication(Bucket=source)
    gone = _until_gone(ctx, s3, source)
    assert gone == _NOT_FOUND, f"after DeleteBucketReplication the read answered {gone!r}"

    got = _refused(lambda: put([_rule("twin", 1, "left/", target),
                                _rule("twin", 2, "right/", target)]))
    assert got == ("InvalidArgument", "Rule Id must be unique"), (
        f"two rules sharing the ID 'twin' answered {got!r}"
    )
    after = _refused(lambda: s3.get_bucket_replication(Bucket=source))
    assert after == _NOT_FOUND, f"after the duplicate-ID refusal the read answered {after!r}"

    got = _refused(lambda: put([_rule("below", -1, "left/", target)]))
    assert got == ("InvalidRequest", "Priority must be between 0 and 2147483647."), (
        f"a rule with Priority -1 answered {got!r}"
    )
    after = _refused(lambda: s3.get_bucket_replication(Bucket=source))
    assert after == _NOT_FOUND, f"after the Priority -1 refusal the read answered {after!r}"

    for storage in ("OUTPOSTS", "EXPRESS_ONEZONE"):
        got = _refused(lambda sc=storage: put([_rule("cls", 1, "left/", target, sc)]))
        assert got == _MALFORMED, f"a destination StorageClass of {storage} answered {got!r}"
        after = _refused(lambda: s3.get_bucket_replication(Bucket=source))
        assert after == _NOT_FOUND, f"after the {storage} refusal the read answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
