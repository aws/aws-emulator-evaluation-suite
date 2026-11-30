"""paired-fastq-direct-upload-serves-each-mate-file."""
from __future__ import annotations

import gzip
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "paired-fastq-direct-upload-serves-each-mate-file"
GROUP = "data-plane"
SERVICES = ["omics"]

_MATE1 = b"@sim2real-pair-7/1\nACGTTGCAACGT\n+\nIIIIIIIIIIII\n"
_MATE2 = b"@sim2real-pair-7/2\nACGTTGCAACGT\n+\nHHHHHHHHHHHH\n"


def _drop_store(omics, store_id: str) -> None:
    # Read set removal finishes after BatchDeleteReadSet returns; the store refuses deletion until then.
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


def _drop_read_set(omics, store_id: str, read_set_id: str) -> None:
    errors = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id]).get("errors", [])
    left = [e for e in errors if e.get("code") != "ResourceNotFoundException"]
    if left:
        raise AssertionError(f"read set deletion reported {left!r}")


def _file(omics, store_id: str, read_set_id: str, which: str) -> bytes:
    body = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, file=which, partNumber=1)
    return gzip.decompress(body["payload"].read())


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A paired-end FASTQ uploaded as SOURCE1 and SOURCE2 becomes one ACTIVE read set with two
    source files, and GetReadSet serves each mate's reads from the file it was uploaded as.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-paired-store-"), tags={"sim2real": "paired"}
    )["id"]
    ctx.on_cleanup(lambda: _drop_store(omics, store_id))

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id,
        sourceFileType="FASTQ",
        subjectId="sim2real-subject-paired",
        sampleId="sim2real-sample-paired",
        name=ctx.unique_name("sim2real-paired-"),
        tags={"sim2real": "paired"},
    )["uploadId"]

    def abort_upload() -> None:
        try:
            omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(abort_upload)

    parts = []
    for source, reads in (("SOURCE1", _MATE1), ("SOURCE2", _MATE2)):
        checksum = omics.upload_read_set_part(
            sequenceStoreId=store_id,
            uploadId=upload_id,
            partSource=source,
            partNumber=1,
            payload=gzip.compress(reads, mtime=0),
        )["checksum"]
        parts.append({"partNumber": 1, "partSource": source, "checksum": checksum})

    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id, parts=parts
    )["readSetId"]
    ctx.on_cleanup(lambda: _drop_read_set(omics, store_id, read_set_id))

    cap_s = 300.0
    budget = _budget_s(ctx, cap_s, 60)
    deadline = time.monotonic() + budget
    meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
    while meta["status"] == "PROCESSING_UPLOAD":
        if time.monotonic() >= deadline and budget < cap_s:
            raise TimeoutError(
                f"read set still PROCESSING_UPLOAD after {budget:.0f}s"
                ": the run budget ended first; not graded"
            )
        assert time.monotonic() < deadline, f"read set still PROCESSING_UPLOAD after {budget:.0f}s"
        time.sleep(2)
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
    assert meta["status"] == "ACTIVE", f"read set ended {meta['status']!r}: {meta.get('statusMessage')!r}"

    files = meta.get("files") or {}
    assert "source1" in files and "source2" in files, (
        f"read set metadata lists files {sorted(files)!r}, expected source1 and source2"
    )

    first = _file(omics, store_id, read_set_id, "SOURCE1")
    second = _file(omics, store_id, read_set_id, "SOURCE2")
    assert first == _MATE1, f"SOURCE1 served {first!r}, expected the first mate's reads"
    assert second == _MATE2, f"SOURCE2 served {second!r}, expected the second mate's reads"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
