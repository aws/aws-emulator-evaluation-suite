"""s3t-bucket-policy-delete-when-absent-is-a-no-op-like-metrics-configuration."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3t-bucket-policy-delete-when-absent-is-a-no-op-like-metrics-configuration"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

MSG_NO_POLICY = "The specified bucket policy does not exist."


def _error(fn):
    """Call fn(); return its (code, message). An unexpected SUCCESS raises, so an emulator that
    accepts what AWS refuses cannot read as a code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be rejected, but it SUCCEEDED and returned {result!r}")


def _create_table_bucket(ctx, s3t):
    name = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=name, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t-"}
    )["arn"]
    ctx.on_cleanup(lambda: s3t.delete_table_bucket(tableBucketARN=arn))
    return name, arn


def _policy_document(bucket_arn: str) -> str:
    import json

    account = bucket_arn.split(":")[4]
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "SimParityBehav",
                    "Effect": "Allow",
                    "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                    "Action": "s3tables:GetTableBucket",
                    "Resource": bucket_arn,
                }
            ],
        }
    )


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1")
def run(ctx) -> None:
    """DeleteTableBucketPolicy on a bucket that never had a policy SUCCEEDS as a no-op, the same
    as DeleteTableBucketMetricsConfiguration's absent-config delete -- the no-op does not fabricate
    a policy, and the identical delete genuinely removes a real one once a policy exists."""
    s3t = ctx.client("s3tables")
    bucket, arn = _create_table_bucket(ctx, s3t)

    # The control: the bucket exists and is readable before anything below touches it.
    assert s3t.get_table_bucket(tableBucketARN=arn)["name"] == bucket, (
        f"the bucket does not read back under {bucket!r}, so the reads below cannot be "
        f"attributed to the policy sub-resource"
    )

    missing_code, missing_message = _error(
        lambda: s3t.get_table_bucket_policy(tableBucketARN=arn)
    )
    assert missing_code == "NotFoundException", (
        f"reading a policy that was never put was refused with {missing_code!r}; real S3 Tables "
        f"answers NotFoundException rather than an empty document"
    )
    assert missing_message == MSG_NO_POLICY, (
        f"expected the exact not-found message {MSG_NO_POLICY!r} for the missing policy, got "
        f"{missing_message!r}"
    )

    # The no-op: deleting a policy that was never put must not raise.
    s3t.delete_table_bucket_policy(tableBucketARN=arn)

    # Effect absent: the no-op delete did not fabricate a policy to read back.
    still_missing_code, still_missing_message = _error(
        lambda: s3t.get_table_bucket_policy(tableBucketARN=arn)
    )
    assert still_missing_code == "NotFoundException", (
        f"after the no-op delete the read was refused with {still_missing_code!r}, expected the "
        f"same NotFoundException -- the delete must be a no-op, not a creation"
    )
    assert still_missing_message == MSG_NO_POLICY, (
        f"expected the exact not-found message {MSG_NO_POLICY!r} after the no-op delete, got "
        f"{still_missing_message!r}"
    )

    # Restore: put a real policy, confirm it round-trips.
    s3t.put_table_bucket_policy(tableBucketARN=arn, resourcePolicy=_policy_document(arn))
    put_policy = s3t.get_table_bucket_policy(tableBucketARN=arn)["resourcePolicy"]
    assert '"s3tables:GetTableBucket"' in put_policy, (
        f"the policy just put does not round-trip its action: {put_policy!r}"
    )

    # The same delete call now genuinely removes a real policy, not just no-ops past an absent one.
    s3t.delete_table_bucket_policy(tableBucketARN=arn)
    final_code, final_message = _error(
        lambda: s3t.get_table_bucket_policy(tableBucketARN=arn)
    )
    assert final_code == "NotFoundException", (
        f"after deleting a real policy the read was refused with {final_code!r}, expected the same "
        f"NotFoundException -- the delete must have genuinely removed the policy"
    )
    assert final_message == MSG_NO_POLICY, (
        f"expected the exact not-found message {MSG_NO_POLICY!r} after deleting a real policy, got "
        f"{final_message!r}"
    )

    # The bucket itself is untouched by any of the policy calls above.
    assert s3t.get_table_bucket(tableBucketARN=arn)["arn"] == arn, (
        f"the bucket stopped reading back as {arn!r} after the policy calls; the no-op delete, the "
        f"accepted delete and the reads between them must all leave the bucket itself untouched"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
