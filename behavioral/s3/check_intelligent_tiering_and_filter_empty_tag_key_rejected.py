"""intelligent-tiering-and-filter-empty-tag-key-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "intelligent-tiering-and-filter-empty-tag-key-rejected"
GROUP = "intelligent-tiering-filter"
SERVICES = ["s3"]

_CONFIG_ID = "cold-reports"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _document(tag_key: str) -> dict:
    return {
        "Id": _CONFIG_ID,
        "Status": "Enabled",
        "Filter": {"And": {"Prefix": "reports/", "Tags": [{"Key": tag_key, "Value": "cold"}]}},
        "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}],
    }


def _drop_bucket(s3, bucket):
    """Delete every object version and marker, then the bucket; NoSuchBucket means already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketIntelligentTieringConfiguration refuses an And filter whose tag key is empty and
    stores nothing, while a one-character tag key, the shortest allowed, is stored and read back.
    """
    s3 = ctx.client("s3")
    # The SDK refuses an empty Key before sending; the service's own answer is the subject.
    raw = ctx.client("s3", config=Config(parameter_validation=False))
    bucket = ctx.unique_name("sim2real-itckey-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    got = _refusal(lambda: raw.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=_CONFIG_ID, IntelligentTieringConfiguration=_document("")
    ))
    assert got == ("InvalidTag", "Tag Key cannot be null or empty."), (
        f"an empty tag key was refused with {got!r}"
    )

    unstored = _refusal(lambda: s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=_CONFIG_ID
    ))
    assert unstored[0] == "NoSuchConfiguration", (
        f"after the refused put, GetBucketIntelligentTieringConfiguration gave {unstored!r}"
    )

    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=_CONFIG_ID, IntelligentTieringConfiguration=_document("k")
    )
    ctx.on_cleanup(lambda: s3.delete_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=_CONFIG_ID))
    stored = s3.get_bucket_intelligent_tiering_configuration(Bucket=bucket, Id=_CONFIG_ID)
    conj = stored["IntelligentTieringConfiguration"]["Filter"]["And"]
    assert conj.get("Prefix") == "reports/", f"stored And filter prefix is {conj.get('Prefix')!r}"
    assert conj.get("Tags") == [{"Key": "k", "Value": "cold"}], (
        f"stored And filter tags are {conj.get('Tags')!r}, expected the one-character key 'k'"
    )
    listed = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket)
    ids = [c["Id"] for c in listed.get("IntelligentTieringConfigurationList", [])]
    assert ids == [_CONFIG_ID], f"the bucket lists configurations {ids!r}, expected only {_CONFIG_ID!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
