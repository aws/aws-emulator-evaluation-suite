"""complete-multipart-read-set-upload-wrong-part-checksum-rejected."""
from __future__ import annotations

import gzip
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "complete-multipart-read-set-upload-wrong-part-checksum-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]

_READS = (
    b"@probe-read-alpha\nTTGACCAGTA\n+\nIIIIHHHHGG\n"
    b"@probe-read-beta\nGGCATTACAG\n+\nHHHHIIIIFF\n"
)
_NUMERIC_ID = re.compile(r"^[0-9]{10,36}$")
_PART_CHECKSUM = re.compile(r"^[A-Za-z0-9+/]{43}=$")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; an accepted call raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo`` and treats only the resource's own not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _other_checksum(checksum: str) -> str:
    """A well-formed base64 digest of the same length as ``checksum`` that differs in its first character."""
    swap = "A" if checksum[0] != "A" else "B"
    return swap + checksum[1:]


def _delete_read_set_and_wait(omics, store_id: str, read_set_id: str) -> None:
    """Delete the read set, then poll its metadata until it is gone or DELETED, so the store can go."""
    result = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
    errors = [e for e in result.get("errors", []) if e.get("code") != "ResourceNotFoundException"]
    if errors:
        raise AssertionError(f"BatchDeleteReadSet reported errors for the read set: {errors!r}")
    deadline = time.monotonic() + 300
    while True:
        try:
            meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if meta["status"] == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"read set still {meta['status']!r} after its delete")
        time.sleep(2)


def _wait_active(ctx, omics, store_id: str, read_set_id: str) -> dict:
    """Poll the read set's metadata until ingest leaves PROCESSING_UPLOAD."""
    left = ctx.time_left()
    _budget_s = 600 if left is None else min(600, max(30, left - 120))
    deadline = time.monotonic() + _budget_s
    while True:
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        if meta["status"] != "PROCESSING_UPLOAD":
            return meta
        if time.monotonic() > deadline:
            raise AssertionError("read set ingest did not leave PROCESSING_UPLOAD in its budget")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Completing a multipart read-set upload with a part checksum that is not the one UploadReadSetPart
    returned is refused and creates no read set; the upload stays open, and completing it with the
    returned checksum yields an ACTIVE read set whose bytes are the uploaded ones.
    """
    omics = ctx.client("omics")
    store_name = ctx.unique_name("sim2real-seqstore-cksum-")
    store_id = omics.create_sequence_store(name=store_name, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_gone(lambda: omics.delete_sequence_store(id=store_id), "ResourceNotFoundException"))
    assert _NUMERIC_ID.match(store_id), f"CreateSequenceStore returned id {store_id!r}, expected 10-36 digits"

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id,
        sourceFileType="FASTQ",
        subjectId="probe-subject-7",
        sampleId="probe-sample-7",
        name=ctx.unique_name("sim2real-readset-cksum-"),
        tags={"sim2real": CHECK},
    )["uploadId"]
    state = {"open": True}

    def _abort_if_open() -> None:
        if state["open"]:
            omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)

    ctx.on_cleanup(_gone(_abort_if_open, "ResourceNotFoundException"))
    assert _NUMERIC_ID.match(upload_id), f"CreateMultipartReadSetUpload returned {upload_id!r}, expected 10-36 digits"

    payload = gzip.compress(_READS, mtime=0)
    checksum = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1, payload=payload
    )["checksum"]
    assert _PART_CHECKSUM.match(checksum), (
        f"UploadReadSetPart returned a checksum of {len(checksum)} characters, expected a 44-character base64 digest"
    )
    wrong = _other_checksum(checksum)

    got = _refusal(
        lambda: omics.complete_multipart_read_set_upload(
            sequenceStoreId=store_id,
            uploadId=upload_id,
            parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": wrong}],
        )
    )
    expected = (
        "ValidationException",
        "One or more of the specified parts could not be found. The part might not have been uploaded,"
        " or the specified checksum might not have matched the part's checksum",
    )
    assert got == expected, f"wrong-checksum completion gave {got!r}, expected {expected!r}"

    open_ids = [
        u["uploadId"] for u in omics.list_multipart_read_set_uploads(sequenceStoreId=store_id).get("uploads", [])
    ]
    assert open_ids == [upload_id], f"after the refusal the store lists {len(open_ids)} open uploads, expected 1"
    read_sets = omics.list_read_sets(sequenceStoreId=store_id).get("readSets", [])
    assert not read_sets, f"the refused completion left {len(read_sets)} read sets in the store, expected 0"

    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id,
        uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": checksum}],
    )["readSetId"]
    state["open"] = False
    ctx.on_cleanup(lambda: _delete_read_set_and_wait(omics, store_id, read_set_id))
    assert _NUMERIC_ID.match(read_set_id), (
        f"CompleteMultipartReadSetUpload returned {read_set_id!r}, expected 10-36 digits"
    )

    meta = _wait_active(ctx, omics, store_id, read_set_id)
    assert meta["status"] == "ACTIVE", f"read set ingest ended {meta['status']!r}, expected 'ACTIVE'"
    body = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert body == payload, f"GetReadSet returned {len(body)} bytes that differ from the {len(payload)} uploaded"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
