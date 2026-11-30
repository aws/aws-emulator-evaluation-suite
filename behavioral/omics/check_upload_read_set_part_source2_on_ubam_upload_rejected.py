"""upload-read-set-part-source2-on-ubam-upload-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upload-read-set-part-source2-on-ubam-upload-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]

_ONLY_FASTQ = "SOURCE2 part source can only be used for FASTQ multipart read set uploads."
_CHUNK = b"sim2real unaligned bam part bytes"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _ignore_missing(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _new_upload(ctx, omics, store_id: str, file_type: str) -> str:
    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id,
        sourceFileType=file_type,
        subjectId="sim2real-subject-src2",
        sampleId="sim2real-sample-src2",
        name=ctx.unique_name(f"sim2real-src2-{file_type.lower()}-"),
        tags={"sim2real": "src2"},
    )["uploadId"]
    ctx.on_cleanup(
        _ignore_missing(
            lambda: omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)
        )
    )
    return upload_id


def _parts(omics, store_id: str, upload_id: str, source: str) -> list:
    out = []
    pages = omics.get_paginator("list_read_set_upload_parts").paginate(
        sequenceStoreId=store_id, uploadId=upload_id, partSource=source
    )
    for page in pages:
        out.extend((p["partNumber"], p["partSource"], p["checksum"]) for p in page["parts"])
    return out


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A second source file is a FASTQ-only concept: a SOURCE2 part is refused on an unaligned BAM
    upload and stores nothing, while the same part is accepted as SOURCE1 there and as SOURCE2 on FASTQ.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-src2-store-"), tags={"sim2real": "src2"}
    )["id"]

    def drop_store() -> None:
        for attempt in range(6):
            try:
                omics.delete_sequence_store(id=store_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or attempt == 5:
                    raise
            time.sleep(2 ** attempt)

    ctx.on_cleanup(drop_store)

    ubam = _new_upload(ctx, omics, store_id, "UBAM")
    fastq = _new_upload(ctx, omics, store_id, "FASTQ")

    got = _refusal(
        lambda: omics.upload_read_set_part(
            sequenceStoreId=store_id, uploadId=ubam, partSource="SOURCE2", partNumber=1, payload=_CHUNK
        )
    )
    assert got == ("ValidationException", _ONLY_FASTQ), f"a SOURCE2 part on a UBAM upload got {got!r}"
    stored = _parts(omics, store_id, ubam, "SOURCE2")
    assert stored == [], f"the refused SOURCE2 part was stored anyway: {stored!r}"

    # the same bytes as SOURCE1 on the UBAM upload are accepted and listed
    first = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=ubam, partSource="SOURCE1", partNumber=1, payload=_CHUNK
    )["checksum"]
    listed = _parts(omics, store_id, ubam, "SOURCE1")
    assert listed == [(1, "SOURCE1", first)], f"UBAM SOURCE1 parts listed as {listed!r}"

    # legal neighbour: SOURCE2 on a FASTQ upload is accepted and listed under SOURCE2
    mate = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=fastq, partSource="SOURCE2", partNumber=1, payload=_CHUNK
    )["checksum"]
    listed = _parts(omics, store_id, fastq, "SOURCE2")
    assert listed == [(1, "SOURCE2", mate)], f"FASTQ SOURCE2 parts listed as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
