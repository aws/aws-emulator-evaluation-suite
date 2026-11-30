"""intelligent-tiering-unknown-access-tier-rejected-and-not-stored."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'intelligent-tiering-unknown-access-tier-rejected-and-not-stored'
GROUP = 'intelligent-tiering'
SERVICES = ['s3']

_SCHEMA = ("MalformedXML",
           "The XML you provided was not well-formed or did not validate against our published schema")


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket itself."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _config(cid: str, tier: str, days: int) -> dict:
    return {"Id": cid, "Status": "Enabled", "Tierings": [{"Days": days, "AccessTier": tier}]}


def _ids(s3, bucket: str) -> set[str]:
    found: set[str] = set()
    token = None
    while True:
        kw = {"Bucket": bucket, **({"ContinuationToken": token} if token else {})}
        page = s3.list_bucket_intelligent_tiering_configurations(**kw)
        found |= {c["Id"] for c in page.get("IntelligentTieringConfigurationList", [])}
        if not page.get("IsTruncated"):
            return found
        token = page["NextContinuationToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An Intelligent-Tiering tier other than ARCHIVE_ACCESS or DEEP_ARCHIVE_ACCESS fails schema
    validation and stores nothing, while the same configuration naming a real tier is kept.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-ittier-")

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    got = _refusal(lambda: s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="bogus-tier",
        IntelligentTieringConfiguration=_config("bogus-tier", "GLACIER_ACCESS", 90)))
    assert got == _SCHEMA, f"tier GLACIER_ACCESS gave {got!r}, expected {_SCHEMA!r}"

    missing = _refusal(lambda: s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="bogus-tier"))
    want = ("NoSuchConfiguration", "The specified configuration does not exist.")
    assert missing == want, f"reading the refused configuration gave {missing!r}, expected {want!r}"

    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="real-tier",
        IntelligentTieringConfiguration=_config("real-tier", "ARCHIVE_ACCESS", 90))
    kept = s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="real-tier")["IntelligentTieringConfiguration"]
    assert kept.get("Tierings") == [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}], (
        f"the ARCHIVE_ACCESS tiering read back as {kept.get('Tierings')!r}"
    )
    assert kept.get("Status") == "Enabled", f"status read back as {kept.get('Status')!r}"

    ids = _ids(s3, bucket)
    assert ids == {"real-tier"}, f"the bucket lists configurations {sorted(ids)!r}, expected only real-tier"

    s3.delete_bucket_intelligent_tiering_configuration(Bucket=bucket, Id="real-tier")
    after = _refusal(lambda: s3.get_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id="real-tier"))
    assert after == want, f"reading the deleted configuration gave {after!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
