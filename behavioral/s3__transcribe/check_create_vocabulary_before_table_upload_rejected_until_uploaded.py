"""create-vocabulary-before-table-upload-rejected-until-uploaded."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-vocabulary-before-table-upload-rejected-until-uploaded"
GROUP = "custom-vocabulary"
SERVICES = ["s3", "transcribe"]

_WAIT_BUDGET_S = 900
_TABLE = "Phrase\tSoundsLike\tIPA\tDisplayAs\nReykjavik\t\t\tReykjavik City\nC.L.I.\t\t\tCLI\n"
_NO_OBJECT = (
    "The URI that you provided doesn't point to an S3 object. "
    "Make sure that the object exists and try your request again."
)
_VOCAB_GONE = (
    "The requested vocabulary couldn't be found. Check the vocabulary name and try your request again."
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an acceptance raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _empty_and_remove(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_vocabulary(tx, name: str) -> None:
    """Delete the vocabulary; one that was never created or is already gone is clean."""
    try:
        tx.delete_vocabulary(VocabularyName=name)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("BadRequestException", "NotFoundException"):
            raise
        first = exc
    try:
        tx.get_vocabulary(VocabularyName=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] == "BadRequestException" and err.get("Message") == _VOCAB_GONE:
            return
        raise
    raise first


def _await_ready(ctx, tx, name: str) -> dict:
    left = ctx.time_left()
    cap = _WAIT_BUDGET_S if left is None else max(5.0, min(_WAIT_BUDGET_S, left - 90))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        vocab = tx.get_vocabulary(VocabularyName=name)
        if vocab["VocabularyState"] == "FAILED":
            raise AssertionError(f"vocabulary failed: {vocab.get('FailureReason')!r}")
        if vocab["VocabularyState"] == "READY":
            return vocab
        if time.monotonic() > deadline:
            raise AssertionError(f"vocabulary still {vocab['VocabularyState']!r} after {cap:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CreateVocabulary pointing at a table key not yet uploaded to the caller's own bucket is
    refused with BadRequestException and leaves no vocabulary; after the upload it reaches READY.
    """
    tx = ctx.client("transcribe")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-txtbl-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _empty_and_remove(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    name = ctx.unique_name("sim2real-xsvc-pending-")
    request = {
        "VocabularyName": name,
        "LanguageCode": "en-US",
        "VocabularyFileUri": f"s3://{bucket}/tables/cities.txt",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    # Registered before the refused call, so a wrongly accepted vocabulary is still removed.
    ctx.on_cleanup(lambda n=name: _remove_vocabulary(tx, n))
    refused = _refusal(lambda: tx.create_vocabulary(**request))
    assert refused == ("BadRequestException", _NO_OBJECT), (
        f"a table key with no object answered {refused!r}"
    )
    lookup = _refusal(lambda: tx.get_vocabulary(VocabularyName=name))
    assert lookup == ("BadRequestException", _VOCAB_GONE), (
        f"the refused vocabulary is readable or answers differently: {lookup!r}"
    )

    s3.put_object(Bucket=bucket, Key="tables/cities.txt", Body=_TABLE.encode())
    created = tx.create_vocabulary(**request)
    assert created["VocabularyName"] == name, (
        f"accepted vocabulary is named {created['VocabularyName']!r}, expected {name!r}"
    )
    ready = _await_ready(ctx, tx, name)
    assert ready["VocabularyName"] == name and ready["LanguageCode"] == "en-US", (
        f"READY vocabulary reads back as {ready['VocabularyName']!r} / {ready['LanguageCode']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
