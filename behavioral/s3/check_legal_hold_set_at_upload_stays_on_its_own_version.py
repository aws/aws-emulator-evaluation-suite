"""legal-hold-set-at-upload-stays-on-its-own-version."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "legal-hold-set-at-upload-stays-on-its-own-version"
GROUP = "object-lock"
SERVICES = ["s3"]

_NO_LOCK = ("NoSuchObjectLockConfiguration", "The specified object does not have a ObjectLock configuration")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming the response."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Lift each legal hold, delete every version and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []):
                if s3.head_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"]).get(
                        "ObjectLockLegalHoldStatus") == "ON":
                    s3.put_object_legal_hold(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                             LegalHold={"Status": "OFF"})
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
            for m in page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A legal hold set by the PutObject header protects only that version: a later upload of the
    key has none, and each later PutObjectLegalHold changes only the version it names.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lhup-")
    args = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    key = "contracts/agreement.pdf"
    first = s3.put_object(Bucket=bucket, Key=key, Body=b"draft one",
                          ObjectLockLegalHoldStatus="ON")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=key, Body=b"draft two")["VersionId"]
    assert first != second, "two uploads of one key in a versioned bucket returned the same VersionId"

    hold_first = s3.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=first)["LegalHold"]
    assert hold_first == {"Status": "ON"}, f"the version uploaded with the header reads hold {hold_first!r}"

    latest = s3.head_object(Bucket=bucket, Key=key)
    assert latest["VersionId"] == second, "HeadObject without VersionId did not resolve to the newest upload"
    assert "ObjectLockLegalHoldStatus" not in latest, (
        f"the newer upload inherited legal hold {latest.get('ObjectLockLegalHoldStatus')!r}"
    )
    got = _refusal(lambda: s3.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=second))
    assert got == _NO_LOCK, f"GetObjectLegalHold on the never-held version gave {got!r}, expected {_NO_LOCK!r}"

    # Holding the second version and lifting the first must each touch only the version named.
    s3.put_object_legal_hold(Bucket=bucket, Key=key, VersionId=second, LegalHold={"Status": "ON"})
    s3.put_object_legal_hold(Bucket=bucket, Key=key, VersionId=first, LegalHold={"Status": "OFF"})
    reads = {
        vid: s3.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=vid)["LegalHold"]
        for vid in (first, second)
    }
    assert reads[first] == {"Status": "OFF"}, f"the lifted version reads hold {reads[first]!r}"
    assert reads[second] == {"Status": "ON"}, f"the newly held version reads hold {reads[second]!r}"
    heads = {
        vid: s3.head_object(Bucket=bucket, Key=key, VersionId=vid).get("ObjectLockLegalHoldStatus")
        for vid in (first, second)
    }
    assert heads == {first: "OFF", second: "ON"}, (
        f"HeadObject legal-hold statuses {sorted(heads.values())!r} disagree with GetObjectLegalHold"
    )
    body = s3.get_object(Bucket=bucket, Key=key, VersionId=first)["Body"].read()
    assert body == b"draft one", f"the first version's bytes changed to {body!r} across hold changes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
