"""list-multipart-uploads-key-marker-alone-skips-its-key-and-lone-upload-id-marker-is-ignored."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-multipart-uploads-key-marker-alone-skips-its-key-and-lone-upload-id-marker-is-ignored"
GROUP = "multipart"
SERVICES = ["s3"]

# The middle key carries two uploads, so a key-marker naming it must drop both.
_PLAN = ("batch/alpha.bin", "batch/kilo.bin", "batch/kilo.bin", "batch/tango.bin")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A key-marker without an upload-id-marker lists only keys after it, dropping every upload of
    the marker's own key; an upload-id-marker without a key-marker is ignored.
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListMultipartUploads.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mpukey-")
    params = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    made = []
    for key in _PLAN:
        upload = s3.create_multipart_upload(Bucket=bucket, Key=key)["UploadId"]
        ctx.on_cleanup(_teardown(
            lambda k=key, u=upload: s3.abort_multipart_upload(Bucket=bucket, Key=k, UploadId=u),
            "NoSuchUpload",
        ))
        made.append((key, upload))
    everything = sorted(made)
    alpha, kilo, tango = _PLAN[0], _PLAN[1], _PLAN[3]

    full = _await_listing(s3, bucket, everything)
    assert sorted(full) == everything, f"the bucket listed {full!r}, expected {everything!r}"
    assert [k for k, _ in full] == sorted(_PLAN), (
        f"uploads must list in ascending key order; got keys {[k for k, _ in full]!r}"
    )

    after_kilo = _pairs(s3.list_multipart_uploads(Bucket=bucket, KeyMarker=kilo))
    assert after_kilo == [p for p in made if p[0] == tango], (
        f"key-marker {kilo!r} alone must list only {tango!r}, dropping both {kilo!r} uploads; "
        f"got {after_kilo!r}"
    )

    between = _pairs(s3.list_multipart_uploads(Bucket=bucket, KeyMarker="batch/bravo.bin"))
    assert sorted(between) == [p for p in everything if p[0] != alpha], (
        f"a key-marker naming no upload must resume at the next key after it; got {between!r}"
    )

    tango_id = next(u for k, u in made if k == tango)
    lone = _pairs(s3.list_multipart_uploads(Bucket=bucket, UploadIdMarker=tango_id))
    assert sorted(lone) == everything, (
        f"an upload-id-marker without a key-marker must be ignored and list all "
        f"{len(everything)} uploads; got {lone!r}"
    )


def _pairs(resp: dict) -> list[tuple[str, str]]:
    """(Key, UploadId) of each listed upload, in the order the response gave them."""
    assert resp.get("IsTruncated") is False, f"a listing of four uploads was truncated: {resp!r}"
    return [(u["Key"], u["UploadId"]) for u in resp.get("Uploads") or []]


def _await_listing(s3, bucket: str, want: list, budget_s: float = 30.0) -> list:
    """The upload listing, polled until it holds ``want``; raises when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = _pairs(s3.list_multipart_uploads(Bucket=bucket))
        if sorted(got) == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"after {budget_s}s the uploads listed as {got!r}, not {want!r}")
        time.sleep(1)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
