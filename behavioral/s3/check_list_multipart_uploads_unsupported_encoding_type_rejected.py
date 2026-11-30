"""list-multipart-uploads-unsupported-encoding-type-rejected."""
from __future__ import annotations

import time
from urllib.parse import unquote_plus

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-multipart-uploads-unsupported-encoding-type-rejected"
GROUP = "multipart-listing"
SERVICES = ["s3"]

# A key whose space, plus sign, parentheses and non-ASCII letter all change under URL encoding.
_KEY = "drafts/q3 summary (v2)+été.bin"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the listing was accepted instead of refused: {answer!r}")


def _empty_and_drop(s3, bucket: str) -> None:
    """Abort every open upload, delete every object version, then delete the bucket."""
    try:
        for page in s3.get_paginator("list_multipart_uploads").paginate(Bucket=bucket):
            for up in page.get("Uploads", []):
                s3.abort_multipart_upload(Bucket=bucket, Key=up["Key"], UploadId=up["UploadId"])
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


def _listed(s3, bucket: str, **extra) -> list[tuple[str, str]]:
    resp = s3.list_multipart_uploads(Bucket=bucket, **extra)
    return [(u["Key"], u["UploadId"]) for u in resp.get("Uploads", [])]


def _converge(read, done, what: str):
    """Re-read until ``done(value)`` holds; a listing may show a fresh write late."""
    value = read()
    for _ in range(10):
        if done(value):
            return value
        time.sleep(2)
        value = read()
    raise AssertionError(f"{what} never converged; last read {value!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """ListMultipartUploads takes only EncodingType=url: another value is refused, while url
    returns the open upload's key percent-encoded and an unencoded listing returns it verbatim.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpuenc-")
    s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
    )
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop(s3, b))
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    upload_id = s3.create_multipart_upload(Bucket=bucket, Key=_KEY)["UploadId"]

    encoded_resp = _converge(
        lambda: s3.list_multipart_uploads(Bucket=bucket, EncodingType="url"),
        lambda r: len(r.get("Uploads", [])) >= 1,
        "the url-encoded listing of the open upload",
    )
    assert encoded_resp.get("EncodingType") == "url", (
        f"an url-encoded listing must echo EncodingType 'url'; got {encoded_resp.get('EncodingType')!r}"
    )
    encoded = [(u["Key"], u["UploadId"]) for u in encoded_resp.get("Uploads", [])]
    assert len(encoded) == 1 and encoded[0][1] == upload_id, (
        f"expected exactly the one open upload in the url-encoded listing; got {len(encoded)} entries"
    )
    wire_key = encoded[0][0]
    assert wire_key != _KEY, f"EncodingType=url left the key unencoded: {wire_key!r}"
    assert unquote_plus(wire_key) == _KEY, (
        f"the url-encoded key {wire_key!r} does not decode back to {_KEY!r}"
    )

    got = _refusal(lambda: s3.list_multipart_uploads(Bucket=bucket, EncodingType="utf8"))
    assert got == ("InvalidArgument", "Invalid Encoding Method specified in Request"), (
        f"EncodingType 'utf8' must be refused as InvalidArgument with its exact message; got {got!r}"
    )

    plain = _listed(s3, bucket)
    assert plain == [(_KEY, upload_id)], (
        f"after the refused listing the upload must still be listed with its raw key; got {plain!r}"
    )

    s3.abort_multipart_upload(Bucket=bucket, Key=_KEY, UploadId=upload_id)
    after_abort = _converge(
        lambda: _listed(s3, bucket, EncodingType="url"), lambda v: v == [], "the post-abort listing"
    )
    assert after_abort == [], f"the aborted upload is still listed: {after_abort!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
