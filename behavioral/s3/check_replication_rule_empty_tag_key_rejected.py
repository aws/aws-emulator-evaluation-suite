"""replication-rule-empty-tag-key-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-rule-empty-tag-key-rejected"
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


def _tag_rule(role_arn: str, dest: str, key: str) -> dict:
    return {
        "Role": role_arn,
        "Rules": [
            {
                "ID": "by-tag",
                "Priority": 1,
                "Status": "Enabled",
                "Filter": {"Tag": {"Key": key, "Value": "hot"}},
                "DeleteMarkerReplication": {"Status": "Disabled"},
                "Destination": {"Bucket": f"arn:aws:s3:::{dest}"},
            }
        ],
    }


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A replication rule filtered on a one-character tag key is stored, while an empty tag key
    is refused and leaves the stored rule as it was.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
    """
    iam = ctx.client("iam")
    # The SDK enforces the key's minimum length itself; switch that off so the service decides.
    s3 = ctx.client("s3", config=Config(parameter_validation=False))

    role = ctx.unique_name("sim2real-behav-s3rk-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST))["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    src = _versioned_bucket(ctx, s3, "sim2real-behav-s3rk-src-")
    dest = _versioned_bucket(ctx, s3, "sim2real-behav-s3rk-dst-")

    s3.put_bucket_replication(Bucket=src, ReplicationConfiguration=_tag_rule(role_arn, dest, "t"))
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_bucket_replication(Bucket=src), "NoSuchBucket")
    )
    stored = s3.get_bucket_replication(Bucket=src)["ReplicationConfiguration"]["Rules"]
    assert [r["Filter"] for r in stored] == [{"Tag": {"Key": "t", "Value": "hot"}}], (
        f"a one-character tag key read back as {[r.get('Filter') for r in stored]!r}"
    )

    code, msg = _refusal(
        lambda: s3.put_bucket_replication(
            Bucket=src, ReplicationConfiguration=_tag_rule(role_arn, dest, "")
        )
    )
    assert code == "InvalidRequest", f"an empty tag key answered {code!r} ({msg!r})"
    assert msg == "Tag key cannot be empty.", f"an empty tag key answered the message {msg!r}"

    after = s3.get_bucket_replication(Bucket=src)["ReplicationConfiguration"]["Rules"]
    assert [(r["ID"], r["Filter"]) for r in after] == [("by-tag", {"Tag": {"Key": "t", "Value": "hot"}})], (
        f"after the refused put the stored rules were {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
