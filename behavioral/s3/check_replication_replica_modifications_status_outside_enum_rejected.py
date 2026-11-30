"""replication-replica-modifications-status-outside-enum-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-replica-modifications-status-outside-enum-rejected"
GROUP = "replication-validation"
SERVICES = ["s3"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _versioned_bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=name: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _sync_rule(role_arn: str, dest: str, sync: str) -> dict:
    return {
        "Role": role_arn,
        "Rules": [
            {
                "ID": "two-way",
                "Priority": 1,
                "Status": "Enabled",
                "Filter": {},
                "SourceSelectionCriteria": {"ReplicaModifications": {"Status": sync}},
                "DeleteMarkerReplication": {"Status": "Disabled"},
                "Destination": {"Bucket": f"arn:aws:s3:::{dest}"},
            }
        ],
    }


def _sync_status(s3, bucket: str) -> list:
    rules = s3.get_bucket_replication(Bucket=bucket)["ReplicationConfiguration"]["Rules"]
    return [
        r.get("SourceSelectionCriteria", {}).get("ReplicaModifications", {}).get("Status")
        for r in rules
    ]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replica modification sync in a replication rule is Enabled or Disabled: Paused is refused as
    malformed and the stored sync status stays, while switching it to Enabled is accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_SourceSelectionCriteria.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    role = ctx.unique_name("sim2real-behav-s3rm-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    src = _versioned_bucket(ctx, s3, "sim2real-behav-s3rm-src-")
    dest = _versioned_bucket(ctx, s3, "sim2real-behav-s3rm-dst-")

    s3.put_bucket_replication(Bucket=src, ReplicationConfiguration=_sync_rule(role_arn, dest, "Disabled"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_replication(Bucket=src), "NoSuchBucket"))
    assert _sync_status(s3, src) == ["Disabled"], f"stored sync status read {_sync_status(s3, src)!r}"

    code, msg = _refusal(
        lambda: s3.put_bucket_replication(
            Bucket=src, ReplicationConfiguration=_sync_rule(role_arn, dest, "Paused")
        )
    )
    assert code == "MalformedXML", f"ReplicaModifications status Paused answered {code!r} ({msg!r})"
    assert msg == (
        "The XML you provided was not well-formed or did not validate against our published schema"
    ), f"ReplicaModifications status Paused answered the message {msg!r}"
    held = _sync_status(s3, src)
    assert held == ["Disabled"], f"after the refused put the replica sync status was {held!r}"

    s3.put_bucket_replication(Bucket=src, ReplicationConfiguration=_sync_rule(role_arn, dest, "Enabled"))
    now = _sync_status(s3, src)
    assert now == ["Enabled"], f"after putting Enabled the replica sync status was {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
