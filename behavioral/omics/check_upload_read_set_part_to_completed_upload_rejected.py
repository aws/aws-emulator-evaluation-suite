"""upload-read-set-part-to-completed-upload-rejected."""
from __future__ import annotations

import gzip
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-read-set-part-to-completed-upload-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]

_READS = b"@sim2real-done-1\nGATTACAGATTACA\n+\nIIIIIIIIIIIIII\n"
_LATE_READS = b"@sim2real-late-1\nCCCCGGGG\n+\nIIIIIIII\n"
_GONE_UPLOAD = (
    "The specified upload does not exist. The upload ID may be invalid, "
    "or the upload may have been aborted or completed."
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _store(ctx, omics) -> str:
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-donepart-store-"), tags={"sim2real": "donepart"}
    )["id"]

    def drop() -> None:
        # The store refuses deletion while a read set is still being removed; wait it out.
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
            time.sleep(min(2 ** attempt, 20))

    ctx.on_cleanup(drop)
    return store_id


def _drop_read_set(omics, store_id: str, read_set_id: str) -> None:
    errors = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id]).get("errors", [])
    left = [e for e in errors if e.get("code") != "ResourceNotFoundException"]
    if left:
        raise AssertionError(f"read set deletion reported {left!r}")


def _await_active(omics, store_id: str, read_set_id: str, budget_s: float, cap_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        if meta["status"] != "PROCESSING_UPLOAD":
            return meta
        if time.monotonic() > deadline:
            if budget_s < cap_s:
                raise TimeoutError(
                    f"read set still PROCESSING_UPLOAD after {budget_s:.0f}s"
                    ": the run budget ended first; not graded"
                )
            raise AssertionError(f"read set still PROCESSING_UPLOAD after {budget_s:.0f}s")
        time.sleep(2)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a direct upload is completed its upload id takes no more parts: UploadReadSetPart is
    refused as not found, and the read set it produced still serves exactly the bytes it was built from.
    """
    omics = ctx.client("omics")
    store_id = _store(ctx, omics)
    payload = gzip.compress(_READS, mtime=0)

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id,
        sourceFileType="FASTQ",
        subjectId="sim2real-subject-done",
        sampleId="sim2real-sample-done",
        name=ctx.unique_name("sim2real-donepart-"),
        tags={"sim2real": "donepart"},
    )["uploadId"]
    ctx.on_cleanup(_teardown_upload(omics, store_id, upload_id))

    # positive control: the same upload id accepts a part while the upload is open
    checksum = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1, payload=payload
    )["checksum"]

    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id,
        uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": checksum}],
    )["readSetId"]
    ctx.on_cleanup(lambda: _drop_read_set(omics, store_id, read_set_id))

    meta = _await_active(omics, store_id, read_set_id, _budget_s(ctx, 300.0, 60), 300.0)
    assert meta["status"] == "ACTIVE", f"read set ended {meta['status']!r}: {meta.get('statusMessage')!r}"

    got = _refusal(
        lambda: omics.upload_read_set_part(
            sequenceStoreId=store_id,
            uploadId=upload_id,
            partSource="SOURCE1",
            partNumber=2,
            payload=gzip.compress(_LATE_READS, mtime=0),
        )
    )
    assert got == ("ResourceNotFoundException", _GONE_UPLOAD), (
        f"a part sent to a completed upload got {got!r}"
    )

    open_ids = set()
    for page in omics.get_paginator("list_multipart_read_set_uploads").paginate(sequenceStoreId=store_id):
        open_ids.update(u["uploadId"] for u in page["uploads"])
    assert upload_id not in open_ids, "the completed upload is still listed as in progress"

    body = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert gzip.decompress(body) == _READS, (
        f"the read set no longer holds the completed upload's reads: {gzip.decompress(body)!r}"
    )


def _teardown_upload(omics, store_id: str, upload_id: str):
    """Abort the upload if it is still open; a completed or aborted one answers not found."""

    def undo() -> None:
        try:
            omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
