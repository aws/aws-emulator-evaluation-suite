"""delete-object-tagging-addressed-to-a-delete-marker-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-object-tagging-addressed-to-a-delete-marker-rejected"
GROUP = "object_tagging"
SERVICES = ["s3"]


def _answer_error(call) -> tuple:
    """(status, code, message) for the error ``call`` raises; a successful call fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        e = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], e["Code"], e.get("Message")
    raise AssertionError(f"removing tags from a delete marker succeeded: {outcome!r}")


def _purge(s3, bucket: str) -> None:
    """Delete each version and delete marker, then the bucket; NoSuchBucket is the only pass."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for row in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=row["Key"], VersionId=row["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A delete marker carries no tag set, so DeleteObjectTagging aimed at its version id is
    refused with 405; the tagged data version underneath keeps its tags until addressed itself.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-dotdm-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _purge(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "ledger/2026-q3.csv"
    written = s3.put_object(Bucket=bucket, Key=key, Body=b"account,balance\nops,4200\n",
                            Tagging="team=finance&retain=seven-years")
    data_version = written["VersionId"]
    tombstone = s3.delete_object(Bucket=bucket, Key=key)
    assert tombstone.get("DeleteMarker") is True, f"deleting the key minted no marker: {tombstone!r}"
    marker_version = tombstone["VersionId"]

    status, code, message = _answer_error(lambda: s3.delete_object_tagging(
        Bucket=bucket, Key=key, VersionId=marker_version))
    assert (code, message) == ("MethodNotAllowed",
                               "The specified method is not allowed against this resource."), (
        f"DeleteObjectTagging on the delete marker's version was answered {code!r}: {message!r}"
    )
    assert status == 405, f"the refusal carried HTTP status {status!r}, expected 405"

    still = s3.get_object_tagging(Bucket=bucket, Key=key, VersionId=data_version)["TagSet"]
    assert sorted((t["Key"], t["Value"]) for t in still) == [
        ("retain", "seven-years"), ("team", "finance")], (
        f"the data version's tags after the refusal were {still!r}"
    )

    # The same call addressed to the data version is accepted and empties its tag set.
    s3.delete_object_tagging(Bucket=bucket, Key=key, VersionId=data_version)
    cleared = s3.get_object_tagging(Bucket=bucket, Key=key, VersionId=data_version)["TagSet"]
    assert cleared == [], f"after removing the data version's tags it still lists {cleared!r}"

    body = s3.get_object(Bucket=bucket, Key=key, VersionId=data_version)["Body"].read()
    assert body == b"account,balance\nops,4200\n", f"the data version's bytes became {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
