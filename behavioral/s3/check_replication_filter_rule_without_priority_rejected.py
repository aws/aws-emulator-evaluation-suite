"""replication-filter-rule-without-priority-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-filter-rule-without-priority-rejected"
GROUP = "replication"
SERVICES = ["s3"]

_NO_PRIORITY = (
    "Priority must be specified for this version of Cross Region Replication configuration "
    "schema. Please refer to S3 Developer Guide for more information."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_versioned_bucket(ctx, s3, name: str) -> None:
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)


def _drop_versioned_bucket(s3, name: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=name)


def _replication_role(ctx, iam, source: str, destination: str) -> str:
    """A role S3 may assume, granted replication on exactly the two buckets of this check."""
    name = ctx.unique_name("sim2real-behav-replprio-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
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
         "Resource": f"arn:aws:s3:::{destination}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="replicate",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"), "NoSuchEntity"))
    return arn


def _accept(ctx, put) -> None:
    """Send ``put`` until S3 accepts it, waiting only while a new role is still propagating."""
    for attempt in range(8):
        try:
            put()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code != "InvalidArgument" or ctx.time_left() < 30 or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 16))


def _rules(s3, bucket: str):
    """The bucket's replication rules, or None when it has no replication configuration."""
    try:
        return s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationConfigurationNotFoundError":
            return None
        raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A replication rule that uses Filter is refused without Priority and nothing is applied;
    the same rule with Priority is accepted, and a Prefix-only rule needs no Priority.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    source = ctx.unique_name("sim2real-behav-replprio-src-")
    destination = ctx.unique_name("sim2real-behav-replprio-dst-")

    # The role is registered first, so it is deleted only after both buckets are gone.
    role_arn = _replication_role(ctx, iam, source, destination)
    for name in (destination, source):
        _make_versioned_bucket(ctx, s3, name)
        ctx.on_cleanup(_teardown(lambda b=name: _drop_versioned_bucket(s3, b), "NoSuchBucket"))
        s3.put_bucket_tagging(Bucket=name,
                              Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})

    target = {"Bucket": f"arn:aws:s3:::{destination}"}

    def put(rule):
        return lambda: s3.put_bucket_replication(
            Bucket=source, ReplicationConfiguration={"Role": role_arn, "Rules": [rule]})

    with_priority = {"ID": "ledger", "Status": "Enabled", "Priority": 4,
                     "Filter": {"Prefix": "ledger/"},
                     "DeleteMarkerReplication": {"Status": "Disabled"},
                     "Destination": target}
    _accept(ctx, put(with_priority))
    applied = _rules(s3, source)
    assert applied is not None and len(applied) == 1, f"the accepted rule reads back as {applied!r}"
    assert (applied[0].get("Priority"), applied[0].get("Filter")) == (4, {"Prefix": "ledger/"}), (
        f"the accepted rule reads back as {applied[0]!r}"
    )
    s3.delete_bucket_replication(Bucket=source)
    assert _rules(s3, source) is None, "DeleteBucketReplication left a configuration behind"

    without_priority = {k: v for k, v in with_priority.items() if k != "Priority"}
    got = _error(put(without_priority))
    assert got == ("InvalidRequest", _NO_PRIORITY), (
        f"a Filter rule without Priority was answered {got!r}"
    )
    assert _rules(s3, source) is None, (
        f"the refused rule left a configuration behind: {_rules(s3, source)!r}"
    )

    prefix_only = {"ID": "ledger", "Status": "Enabled", "Prefix": "ledger/",
                   "Destination": target}
    s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration={"Role": role_arn, "Rules": [prefix_only]})
    legacy = _rules(s3, source)
    assert legacy is not None and len(legacy) == 1, f"the Prefix rule reads back as {legacy!r}"
    assert legacy[0].get("Prefix") == "ledger/" and "Filter" not in legacy[0], (
        f"the Prefix-only rule reads back as {legacy[0]!r}"
    )

    s3.put_bucket_replication(
        Bucket=source, ReplicationConfiguration={"Role": role_arn, "Rules": [with_priority]})
    restored = _rules(s3, source)
    assert restored is not None and [r.get("Priority") for r in restored] == [4], (
        f"the rule restated with Priority reads back as {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
