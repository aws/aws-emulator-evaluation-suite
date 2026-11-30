"""complete-read-set-upload-without-first-source-rejected."""
from __future__ import annotations

import gzip
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-read-set-upload-without-first-source-rejected"
GROUP = "negative-classes"
SERVICES = ["omics"]

_FORWARD = b"@m1/1\nAACCGGTTAACC\n+\nHHHHHHHHHHHH\n"
_REVERSE = b"@m1/2\nGGTTAACCGGTT\n+\nHHHHHHHHHHHH\n"


def _error_of(fn) -> tuple[str, str]:
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted and returned {value!r}; a refusal was expected")


def _uploads_in(omics, store_id: str) -> set[str]:
    seen: set[str] = set()
    token = None
    while True:
        args = {"sequenceStoreId": store_id, **({"nextToken": token} if token else {})}
        page = omics.list_multipart_read_set_uploads(**args)
        seen.update(u["uploadId"] for u in page.get("uploads", []))
        token = page.get("nextToken")
        if not token:
            return seen


def _close_upload(omics, store_id: str, upload_id: str) -> None:
    if upload_id in _uploads_in(omics, store_id):
        omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)


def _drop_read_set(omics, store_id: str, read_set_id: str) -> None:
    try:
        omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_store(omics, store_id: str) -> None:
    for attempt in range(10):
        try:
            omics.delete_sequence_store(id=store_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))


def _part(omics, store_id: str, upload_id: str, source: str, text: bytes) -> dict:
    checksum = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource=source, partNumber=1,
        payload=gzip.compress(text),
    )["checksum"]
    return {"partNumber": 1, "partSource": source, "checksum": checksum}


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A read set upload completed with only its second-mate file is refused because the first
    source is required; once the first mate is uploaded, the same upload completes as a pair.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-omsrc-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(lambda sid=store_id: _drop_store(omics, sid))

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId="subject-src",
        sampleId="sample-src", name=ctx.unique_name("sim2real-omsrc-rs-"),
        tags={"sim2real": CHECK},
    )["uploadId"]
    ctx.on_cleanup(lambda uid=upload_id: _close_upload(omics, store_id, uid))
    second = _part(omics, store_id, upload_id, "SOURCE2", _REVERSE)

    refused = _error_of(lambda: omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id, parts=[second]
    ))
    assert refused == (
        "ValidationException", "The provided parts list must contains parts for the first source."
    ), f"completing with only SOURCE2 was refused with {refused!r}"
    assert upload_id in _uploads_in(omics, store_id), "the refused completion closed the upload"

    first = _part(omics, store_id, upload_id, "SOURCE1", _FORWARD)
    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id, parts=[first, second]
    )["readSetId"]
    ctx.on_cleanup(lambda rid=read_set_id: _drop_read_set(omics, store_id, rid))

    cap_s = 300.0
    timeout_s = _budget_s(ctx, cap_s, 90)
    deadline = time.monotonic() + timeout_s
    meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
    while meta["status"] == "PROCESSING_UPLOAD":
        if time.monotonic() > deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    "the paired read set never left PROCESSING_UPLOAD"
                    ": the run budget ended first; not graded"
                )
            raise AssertionError("the paired read set never left PROCESSING_UPLOAD")
        time.sleep(2)
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
    assert meta["status"] == "ACTIVE", f"the paired read set settled as {meta['status']!r}"
    assert meta["sequenceInformation"]["totalReadCount"] == 2, (
        f"totalReadCount {meta['sequenceInformation']['totalReadCount']!r}, expected 2 mates"
    )
    for source, text in (("SOURCE1", _FORWARD), ("SOURCE2", _REVERSE)):
        body = gzip.decompress(omics.get_read_set(
            sequenceStoreId=store_id, id=read_set_id, partNumber=1, file=source
        )["payload"].read())
        assert body == text, f"{source} served {body!r}, expected {text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
