"""reuploaded-read-set-part-replaces-earlier-bytes."""
from __future__ import annotations

import gzip
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reuploaded-read-set-part-replaces-earlier-bytes"
GROUP = "data-plane"
SERVICES = ["omics"]


def _fastq(tag: str, bases: str) -> bytes:
    text = "".join(f"@{tag}-{n}\n{bases}\n+\n{'J' * len(bases)}\n" for n in range(5))
    return gzip.compress(text.encode(), mtime=0)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_read_set(omics, store_id: str, read_set_id: str) -> None:
    """Delete the read set and wait until it is gone, so its store can be deleted after it."""
    omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
    status = "?"
    for _ in range(30):
        try:
            status = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"read set still {status!r} after BatchDeleteReadSet")


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Uploading a part number a second time replaces the first part: the upload lists one part
    with the new checksum, and the completed read set serves the second bytes, not the first.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-behav-rpart-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id),
                             "ResourceNotFoundException"))

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId="rpart-subject",
        sampleId="rpart-sample", name=ctx.unique_name("sim2real-behav-rpartrs-"),
        tags={"sim2real": CHECK},
    )["uploadId"]
    ctx.on_cleanup(_teardown(
        lambda: omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id),
        "ResourceNotFoundException", "NotSupportedOperationException",
    ))

    first = _fastq("old", "TACGGATCCA" * 4)
    second = _fastq("new", "GGCATTCAGT" * 7)
    sums = []
    for data in (first, second):
        sums.append(omics.upload_read_set_part(
            sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1,
            payload=data,
        )["checksum"])
    assert sums[0] != sums[1], f"two different payloads returned one checksum {sums[0]!r}"

    parts = omics.list_read_set_upload_parts(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1"
    )["parts"]
    listed = [(p["partNumber"], p["checksum"], p["partSize"]) for p in parts]
    assert listed == [(1, sums[1], len(second))], (
        f"after re-uploading part 1 the upload lists {listed!r}, "
        f"expected only part 1 with the second checksum and {len(second)} bytes"
    )

    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": sums[1]}],
    )["readSetId"]
    ctx.on_cleanup(lambda: _remove_read_set(omics, store_id, read_set_id))

    cap_s = 240.0
    timeout_s = _budget_s(ctx, cap_s, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        if meta["status"] != "PROCESSING_UPLOAD" or time.monotonic() > deadline:
            break
        time.sleep(2)
    if meta["status"] == "PROCESSING_UPLOAD" and timeout_s < cap_s:
        raise TimeoutError(
            "read set ended 'PROCESSING_UPLOAD': the run budget ended first; not graded"
        )
    assert meta["status"] == "ACTIVE", (
        f"read set ended {meta['status']!r}: {meta.get('statusMessage')!r}"
    )
    assert meta["files"]["source1"]["contentLength"] == len(second), (
        f"metadata reports {meta['files']['source1']['contentLength']!r} bytes, "
        f"expected the second upload's {len(second)}"
    )
    assert meta["sequenceInformation"]["totalReadCount"] == 5, (
        f"metadata counts {meta['sequenceInformation']['totalReadCount']!r} reads, expected 5"
    )
    assert meta["sequenceInformation"]["totalBaseCount"] == 5 * 70, (
        f"metadata counts {meta['sequenceInformation']['totalBaseCount']!r} bases, expected 350"
    )

    body = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert body == second, (
        f"GetReadSet returned {len(body)} bytes; first upload {len(first)}, second {len(second)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
