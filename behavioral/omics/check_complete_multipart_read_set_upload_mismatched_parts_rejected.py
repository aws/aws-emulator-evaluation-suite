"""complete-multipart-read-set-upload-mismatched-parts-rejected."""
from __future__ import annotations

import gzip
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "complete-multipart-read-set-upload-mismatched-parts-rejected"
GROUP = "overly-permissive"
SERVICES = ["omics"]

_READS = gzip.compress(b"@sim-read-a\nTTGACCGTAA\n+\nIIIIIIIIII\n@sim-read-b\nGGCATTACGA\n+\nIIIIIIIIII\n")


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the completion to be refused, it returned {result!r}")


def _delete_store(omics, store_id: str) -> None:
    """Delete the store, waiting out the conflict a read set that is still being removed holds."""
    delay = 1.0
    for _ in range(8):
        try:
            omics.delete_sequence_store(id=store_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    omics.delete_sequence_store(id=store_id)


def _abort_upload(omics, store_id: str, upload_id: str) -> None:
    try:
        omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_read_set(omics, store_id: str, read_set_id: str) -> None:
    failed = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id]).get("errors", [])
    if any(e.get("code") != "ResourceNotFoundException" for e in failed):
        raise AssertionError(f"read set delete reported {failed!r}")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """CompleteMultipartReadSetUpload refuses a wrong checksum, an empty parts list and a list without
    the first source, leaving the upload open and no read set, then completes with the right parts."""
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(name=ctx.unique_name("sim2real-omcmp-"), tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _delete_store(omics, store_id))

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId="sim-subject", sampleId="sim-sample",
        name=ctx.unique_name("sim2real-omcmp-rs-"),
    )["uploadId"]
    ctx.on_cleanup(lambda: _abort_upload(omics, store_id, upload_id))

    checksum = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1, payload=_READS,
    )["checksum"]
    right = [{"partNumber": 1, "partSource": "SOURCE1", "checksum": checksum}]
    wrong = "A" * len(checksum)
    assert wrong != checksum, f"the uploaded part's checksum {checksum!r} is the deliberately wrong one"

    def complete(parts):
        return omics.complete_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id, parts=parts)

    got = _refused(lambda: complete([{**right[0], "checksum": wrong}]))
    assert got == ("ValidationException",
                   "One or more of the specified parts could not be found. The part might not have been "
                   "uploaded, or the specified checksum might not have matched the part's checksum"), (
        f"a mismatched checksum answered {got!r}"
    )
    got = _refused(lambda: complete([]))
    assert got == ("ValidationException", "The provided parts list is empty."), f"an empty parts list answered {got!r}"
    got = _refused(lambda: complete([{**right[0], "partSource": "SOURCE2"}]))
    assert got == ("ValidationException", "The provided parts list must contains parts for the first source."), (
        f"a parts list naming only SOURCE2 answered {got!r}"
    )

    # the refusals consumed nothing: the upload is still open and the store holds no read set
    open_ids = [u["uploadId"] for u in omics.list_multipart_read_set_uploads(sequenceStoreId=store_id)["uploads"]]
    assert open_ids == [upload_id], f"after the refusals the open uploads are {open_ids!r}, expected only this one"
    # an empty store's answer omits readSets altogether
    stored = omics.list_read_sets(sequenceStoreId=store_id).get("readSets", [])
    assert stored == [], f"a refused completion left read sets behind: {stored!r}"

    read_set_id = complete(right)["readSetId"]
    ctx.on_cleanup(lambda: _delete_read_set(omics, store_id, read_set_id))

    left = ctx.time_left()
    deadline = time.monotonic() + (min(240, left - 60) if left else 240)
    meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
    while meta["status"] == "PROCESSING_UPLOAD" and time.monotonic() < deadline:
        time.sleep(2)
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
    assert meta["status"] == "ACTIVE", f"the completed read set is {meta['status']!r}: {meta.get('statusMessage')!r}"
    body = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert body == _READS, f"the read set's part 1 holds {body!r}, not the uploaded bytes"
    # the same listing that was empty after the refusals now reports the completed read set
    listed = [r["id"] for r in omics.list_read_sets(sequenceStoreId=store_id).get("readSets", [])]
    assert listed == [read_set_id], f"after the completion the store lists {len(listed)} read sets, expected only this one"

    got = _refused(lambda: complete(right))
    assert got == ("ResourceNotFoundException",
                   "The specified upload does not exist. The upload ID may be invalid, or the upload may "
                   "have been aborted or completed."), f"completing the finished upload again answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
