"""complete-read-set-upload-mismatched-checksum-rejected."""
from __future__ import annotations

import gzip
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-read-set-upload-mismatched-checksum-rejected"
GROUP = "negative-classes"
SERVICES = ["omics"]

_FASTQ = b"@r1\nGATTACAGATTACA\n+\nFFFFFFFFFFFFFF\n@r2\nCATCATCATCAT\n+\nFFFFFFFFFFFF\n"
_NOT_FOUND_PARTS = (
    "One or more of the specified parts could not be found. The part might not have been "
    "uploaded, or the specified checksum might not have matched the part's checksum"
)


def _rejection(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; its success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _open_uploads(omics, store_id: str) -> set[str]:
    ids: set[str] = set()
    token = None
    while True:
        kw = {"sequenceStoreId": store_id}
        if token:
            kw["nextToken"] = token
        page = omics.list_multipart_read_set_uploads(**kw)
        ids |= {u["uploadId"] for u in page.get("uploads", [])}
        token = page.get("nextToken")
        if not token:
            return ids


def _abort_if_open(omics, store_id: str, upload_id: str) -> None:
    if upload_id in _open_uploads(omics, store_id):
        omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)


def _delete_store(omics, store_id: str) -> None:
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


def _delete_read_set(omics, store_id: str, read_set_id: str) -> None:
    try:
        omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _read_set_names(omics, store_id: str, name: str) -> list[str]:
    found: list[str] = []
    for page in omics.get_paginator("list_read_sets").paginate(
        sequenceStoreId=store_id, filter={"name": name}
    ):
        found += [r["id"] for r in page.get("readSets", [])]
    return found


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Completing a read set upload with a checksum that is not the uploaded part's is refused,
    creates no read set and leaves the upload open; the same upload then completes with the
    checksum UploadReadSetPart returned and serves the uploaded reads.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-omsum-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(lambda sid=store_id: _delete_store(omics, sid))

    name = ctx.unique_name("sim2real-omsum-rs-")
    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId="subject-sum",
        sampleId="sample-sum", name=name, tags={"sim2real": CHECK},
    )["uploadId"]
    ctx.on_cleanup(lambda uid=upload_id: _abort_if_open(omics, store_id, uid))
    checksum = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1,
        payload=gzip.compress(_FASTQ),
    )["checksum"]
    wrong = ("A" if checksum[0] != "A" else "B") + checksum[1:]

    got = _rejection(lambda: omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": wrong}],
    ))
    assert got == ("ValidationException", _NOT_FOUND_PARTS), (
        f"a mismatched part checksum was refused with {got!r}"
    )
    assert _read_set_names(omics, store_id, name) == [], "the refused completion created a read set"
    assert upload_id in _open_uploads(omics, store_id), (
        "the refused completion closed the upload; it should stay open for a retry"
    )

    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": checksum}],
    )["readSetId"]
    ctx.on_cleanup(lambda rid=read_set_id: _delete_read_set(omics, store_id, rid))

    cap_s = 300.0
    timeout_s = _budget_s(ctx, cap_s, 90)
    deadline = time.monotonic() + timeout_s
    while True:
        status = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)["status"]
        if status != "PROCESSING_UPLOAD":
            break
        if time.monotonic() > deadline:
            if timeout_s < cap_s:
                raise TimeoutError(
                    "read set still PROCESSING_UPLOAD: the run budget ended first; not graded"
                )
            raise AssertionError("read set still PROCESSING_UPLOAD when the wait ran out")
        time.sleep(2)
    assert status == "ACTIVE", f"the corrected completion settled as {status!r}, expected ACTIVE"
    served = gzip.decompress(omics.get_read_set(
        sequenceStoreId=store_id, id=read_set_id, partNumber=1, file="SOURCE1"
    )["payload"].read())
    assert served == _FASTQ, f"read set served {served!r}, expected the uploaded reads"
    listed = _read_set_names(omics, store_id, name)
    for _ in range(15):
        if listed == [read_set_id]:
            break
        time.sleep(2)
        listed = _read_set_names(omics, store_id, name)
    assert listed == [read_set_id], (
        f"listing by name returned {len(listed)} read set(s), expected the one completed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
