"""put-object-tagging-duplicate-key-on-a-noncurrent-version-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-tagging-duplicate-key-on-a-noncurrent-version-rejected"
GROUP = "tagging"
SERVICES = ["s3"]

_KEY = "reports/q3.json"
_SAME_KEY_TWICE = ("InvalidTag", "Cannot provide multiple Tags with the same key")


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the tag set with a repeated key was accepted: {answer!r}")


def _tags_of(s3, bucket: str, version: str) -> dict:
    found = s3.get_object_tagging(Bucket=bucket, Key=_KEY, VersionId=version)["TagSet"]
    return {t["Key"]: t["Value"] for t in found}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Tag keys on an object version are unique and case-sensitive: keys differing only in case
    are kept apart, a repeated key is refused InvalidTag and leaves every version's tags as they were.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-tagdupver-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    older = s3.put_object(Bucket=bucket, Key=_KEY, Body=b'{"rev": 1}')["VersionId"]
    newer = s3.put_object(Bucket=bucket, Key=_KEY, Body=b'{"rev": 2}', Tagging="team=finance")[
        "VersionId"
    ]
    assert older != newer, f"two writes to a versioned key returned one version id ({older!r})"

    # Legal neighbour: keys that differ only in letter case are distinct keys.
    s3.put_object_tagging(Bucket=bucket, Key=_KEY, VersionId=older, Tagging={"TagSet": [
        {"Key": "Stage", "Value": "archived"}, {"Key": "stage", "Value": "draft"},
    ]})
    assert _tags_of(s3, bucket, older) == {"Stage": "archived", "stage": "draft"}, (
        f"the older version's case-variant tags read back as {_tags_of(s3, bucket, older)!r}"
    )

    repeated = {"TagSet": [
        {"Key": "Stage", "Value": "archived"},
        {"Key": "owner", "Value": "ops"},
        {"Key": "owner", "Value": "ops"},
    ]}
    got = _refused(lambda: s3.put_object_tagging(
        Bucket=bucket, Key=_KEY, VersionId=older, Tagging=repeated))
    assert got == _SAME_KEY_TWICE, f"an identical repeated tag key was refused as {got!r}"

    # Nothing of the refused set landed on either version.
    assert _tags_of(s3, bucket, older) == {"Stage": "archived", "stage": "draft"}, (
        f"after the refusal the older version's tags are {_tags_of(s3, bucket, older)!r}"
    )
    assert _tags_of(s3, bucket, newer) == {"team": "finance"}, (
        f"after the refusal the current version's tags are {_tags_of(s3, bucket, newer)!r}"
    )

    # The same set without the repeat is accepted and replaces the older version's tags.
    answered = s3.put_object_tagging(Bucket=bucket, Key=_KEY, VersionId=older, Tagging={
        "TagSet": repeated["TagSet"][:2]})
    assert answered.get("VersionId") == older, (
        f"PutObjectTagging answered version {answered.get('VersionId')!r}, not the one it tagged"
    )
    assert _tags_of(s3, bucket, older) == {"Stage": "archived", "owner": "ops"}, (
        f"the corrected set read back as {_tags_of(s3, bucket, older)!r}"
    )
    assert _tags_of(s3, bucket, newer) == {"team": "finance"}, (
        f"tagging the older version changed the current one to {_tags_of(s3, bucket, newer)!r}"
    )


def _remove_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
