"""complete-read-set-upload-twice-rejected."""
from __future__ import annotations

import gzip
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-read-set-upload-twice-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop(omics, store_id: str, read_set_id: str) -> None:
    """BatchDeleteReadSet, then wait for the read set to be gone before its store is deleted."""
    omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
    state = "?"
    for _ in range(30):
        try:
            state = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"read set still {state!r} after its delete")


def _stored(omics, store_id: str) -> list[str]:
    found: list[str] = []
    for page in omics.get_paginator("list_read_sets").paginate(sequenceStoreId=store_id):
        found.extend(r["id"] for r in page.get("readSets", []))
    return sorted(found)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An upload completes once into one read set; completing the same upload again with the same
    parts is refused and the store still holds exactly that one read set.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-behav-twice-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id),
                             "ResourceNotFoundException"))

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId="twice-subject",
        sampleId="twice-sample", name=ctx.unique_name("sim2real-behav-twicers-"),
        tags={"sim2real": CHECK},
    )["uploadId"]
    ctx.on_cleanup(_teardown(
        lambda: omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id),
        "ResourceNotFoundException", "NotSupportedOperationException",
    ))

    bases = "CATGCATGTT" * 3
    data = gzip.compress(
        "".join(f"@once{n}\n{bases}\n+\n{'G' * len(bases)}\n" for n in range(2)).encode(), mtime=0
    )
    checksum = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1,
        payload=data,
    )["checksum"]
    parts = [{"partNumber": 1, "partSource": "SOURCE1", "checksum": checksum}]

    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id, parts=parts
    )["readSetId"]
    ctx.on_cleanup(lambda: _drop(omics, store_id, read_set_id))

    cap_s = 240.0
    timeout_s = _budget_s(ctx, cap_s, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        status = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)["status"]
        if status != "PROCESSING_UPLOAD" or time.monotonic() > deadline:
            break
        time.sleep(2)
    if status == "PROCESSING_UPLOAD" and timeout_s < cap_s:
        raise TimeoutError(
            "the completed read set ended 'PROCESSING_UPLOAD'"
            ": the run budget ended first; not graded"
        )
    assert status == "ACTIVE", f"the completed read set ended {status!r}"

    try:
        again = omics.complete_multipart_read_set_upload(
            sequenceStoreId=store_id, uploadId=upload_id, parts=parts
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        rid = again["readSetId"]
        ctx.on_cleanup(lambda: _drop(omics, store_id, rid))
        raise AssertionError(f"a second completion of the upload succeeded with {again!r}")
    gone = (
        "The specified upload does not exist. The upload ID may be invalid, "
        "or the upload may have been aborted or completed."
    )
    assert got == ("ResourceNotFoundException", gone), (
        f"the second completion was refused with {got!r}"
    )

    assert _stored(omics, store_id) == [read_set_id], (
        f"the store lists {_stored(omics, store_id)!r}, expected only the first completion's set"
    )
    body = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert body == data, f"the read set serves {len(body)} bytes, not the {len(data)} uploaded"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
