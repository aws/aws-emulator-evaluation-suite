"""list-object-versions-unsupported-encoding-type-rejected."""
from __future__ import annotations

import time
from urllib.parse import unquote_plus

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-object-versions-unsupported-encoding-type-rejected"
GROUP = "version-listing"
SERVICES = ["s3"]

_KEY = "ledger/2024 close & audit (final)+ñ.csv"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the version listing was accepted instead of refused: {answer!r}")


def _purge(s3, bucket: str) -> None:
    """Remove every version and delete marker, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise


def _history(s3, bucket: str, **extra) -> dict:
    resp = s3.list_object_versions(Bucket=bucket, **extra)
    return {
        "encoding": resp.get("EncodingType"),
        "versions": sorted((v["Key"], v["VersionId"]) for v in resp.get("Versions", [])),
        "markers": sorted((m["Key"], m["VersionId"]) for m in resp.get("DeleteMarkers", [])),
    }


def _until(read, done, what: str):
    """Re-read until ``done(value)``; a listing may surface a fresh write late."""
    value = read()
    for _ in range(10):
        if done(value):
            return value
        time.sleep(2)
        value = read()
    raise AssertionError(f"{what} never converged; last read {value!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListObjectVersions takes only EncodingType=url: another value is refused, while url
    percent-encodes the key of every version and delete marker of a versioned object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-verenc-")
    s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
    )
    ctx.on_cleanup(lambda b=bucket: _purge(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"draft")["VersionId"]
    second = s3.put_object(Bucket=bucket, Key=_KEY, Body=b"final")["VersionId"]
    marker = s3.delete_object(Bucket=bucket, Key=_KEY)["VersionId"]

    encoded = _until(
        lambda: _history(s3, bucket, EncodingType="url"),
        lambda h: len(h["versions"]) == 2 and len(h["markers"]) == 1,
        "the url-encoded version listing",
    )
    assert encoded["encoding"] == "url", f"EncodingType was echoed as {encoded['encoding']!r}"
    listed_keys = {k for k, _ in encoded["versions"] + encoded["markers"]}
    assert len(listed_keys) == 1, f"one key was listed under several spellings: {listed_keys!r}"
    wire_key = listed_keys.pop()
    assert wire_key != _KEY and unquote_plus(wire_key) == _KEY, (
        f"url encoding produced {wire_key!r}, which is not an encoding of {_KEY!r}"
    )
    assert {v for _, v in encoded["versions"]} == {first, second}, (
        "the url-encoded listing does not hold exactly the two written versions"
    )
    assert [v for _, v in encoded["markers"]] == [marker], (
        "the url-encoded listing does not hold exactly the one delete marker"
    )

    got = _refusal(lambda: s3.list_object_versions(Bucket=bucket, EncodingType="base64"))
    assert got == ("InvalidArgument", "Invalid Encoding Method specified in Request"), (
        f"EncodingType 'base64' must be refused as InvalidArgument with its exact message; got {got!r}"
    )

    again = _history(s3, bucket, EncodingType="url")
    assert again == encoded, (
        f"the version history changed across the refused listing: {encoded!r} became {again!r}"
    )
    current = _refusal(lambda: s3.head_object(Bucket=bucket, Key=_KEY))
    assert current == ("404", "Not Found"), f"the delete marker no longer hides the key: {current!r}"
    body = s3.get_object(Bucket=bucket, Key=_KEY, VersionId=first)["Body"].read()
    assert body == b"draft", f"the first version reads back {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
