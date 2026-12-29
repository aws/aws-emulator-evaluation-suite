"""restore-object-without-an-integrity-header-is-accepted."""
from __future__ import annotations

import base64
import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-without-an-integrity-header-is-accepted"
GROUP = "restore"
SERVICES = ["s3"]

_REQUEST = {"Days": 1, "GlacierJobParameters": {"Tier": "Bulk"}}


def _forget_bucket(s3, bucket: str):
    """A cleanup that removes every object version, then the bucket; only NoSuchBucket is gone."""

    def run_it() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return run_it


def _integrity_headers(headers) -> list[str]:
    """The names of the sent headers that carry a digest of the request body."""
    names = [name.lower() for name in headers.keys()]
    return sorted(n for n in names if n == "content-md5" or n.startswith("x-amz-checksum-")
                  or n == "x-amz-sdk-checksum-algorithm")


def _md5_stamper(stamp: dict):
    """A before-sign hook that sets Content-MD5 to ``stamp['md5']`` whenever one is set."""

    def hook(request, **_):
        if stamp.get("md5"):
            request.headers["Content-MD5"] = stamp["md5"]

    return hook


def _header_recorder(sent: dict):
    """A before-send hook that keeps the integrity header names of the request it sees."""

    def hook(request, **_):
        sent["integrity"] = _integrity_headers(request.headers)

    return hook


def _refusal(call) -> tuple:
    """(code, message) of the error ``call`` raises; an accepted call fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused, but returned {result!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RestoreObject on an archived object is accepted with no Content-MD5 and no checksum header
    and starts the restore, while a Content-MD5 of other bytes is refused and starts none.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
    """
    s3 = ctx.client("s3")
    bare = ctx.client("s3", config=Config(request_checksum_calculation="when_required"))
    stamp: dict = {}
    sent: dict = {}
    bare.meta.events.register("before-sign.s3.RestoreObject", _md5_stamper(stamp))
    bare.meta.events.register("before-send.s3.RestoreObject", _header_recorder(sent))

    bucket = ctx.unique_name("sim2real-rstbare-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_forget_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "cold/ledger-2019.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"year,total\n2019,4410\n", StorageClass="GLACIER")
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("StorageClass") == "GLACIER", f"StorageClass is {head.get('StorageClass')!r}"
    assert "Restore" not in head, f"a new archived object already reports {head['Restore']!r}"

    stamp["md5"] = base64.b64encode(hashlib.md5(b"some other request body").digest()).decode()
    refused = _refusal(lambda: bare.restore_object(Bucket=bucket, Key=key, RestoreRequest=_REQUEST))
    assert sent.get("integrity") == ["content-md5"], f"the refused request sent {sent.get('integrity')!r}"
    code, message = refused
    assert code == "BadDigest", f"a wrong Content-MD5 answered {refused!r}"
    assert message == "The Content-MD5 you specified did not match what we received.", (
        f"the BadDigest refusal carried message {message!r}"
    )
    still = s3.head_object(Bucket=bucket, Key=key)
    assert "Restore" not in still, f"the refused restore started one: {still['Restore']!r}"

    stamp["md5"] = None
    answer = bare.restore_object(Bucket=bucket, Key=key, RestoreRequest=_REQUEST)
    assert sent.get("integrity") == [], f"the bare request carried {sent.get('integrity')!r}"
    status = answer["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"RestoreObject with no integrity header answered HTTP {status!r}"

    # A restore in progress or already finished both prove it started; its duration is not graded.
    started = s3.head_object(Bucket=bucket, Key=key).get("Restore") or ""
    assert started.startswith(('ongoing-request="true"', 'ongoing-request="false"')), (
        f"after the accepted Bulk restore HeadObject reports Restore={started!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
