"""complete-read-set-upload-with-replaced-part-checksum-rejected."""
from __future__ import annotations

import gzip
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-read-set-upload-with-replaced-part-checksum-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]

_FIRST = b"@sim2real-v1-1\nACGTACGT\n+\nHHHHHHHH\n"
_SECOND = b"@sim2real-v2-1\nTTTTGGGGCCCCAAAA\n+\nJJJJJJJJJJJJJJJJ\n"
_PART_MISSING = (
    "One or more of the specified parts could not be found. The part might not have been uploaded, "
    "or the specified checksum might not have matched the part's checksum"
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, naming what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but was accepted: {answer!r}")


def _make_store(ctx, omics) -> str:
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-replaced-store-"), tags={"sim2real": "replaced"}
    )["id"]

    def drop() -> None:
        # A read set being removed keeps the store busy for a moment; back off and retry.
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


def _open_upload_ids(omics, store_id: str) -> set:
    ids = set()
    for page in omics.get_paginator("list_multipart_read_set_uploads").paginate(sequenceStoreId=store_id):
        ids.update(u["uploadId"] for u in page["uploads"])
    return ids


def _read_set_ids(omics, store_id: str) -> set:
    ids = set()
    for page in omics.get_paginator("list_read_sets").paginate(sequenceStoreId=store_id):
        # An empty store answers without the readSets member.
        ids.update(r["id"] for r in page.get("readSets", []))
    return ids


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Re-sending a part number replaces that part, so completing with the replaced part's checksum
    is refused and creates nothing, while the current checksum completes to the replacement's reads.
    """
    omics = ctx.client("omics")
    store_id = _make_store(ctx, omics)
    first = gzip.compress(_FIRST, mtime=0)
    second = gzip.compress(_SECOND, mtime=0)

    upload_id = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id,
        sourceFileType="FASTQ",
        subjectId="sim2real-subject-replaced",
        sampleId="sim2real-sample-replaced",
        name=ctx.unique_name("sim2real-replaced-"),
        tags={"sim2real": "replaced"},
    )["uploadId"]

    def abort_upload() -> None:
        try:
            omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(abort_upload)

    def send(body: bytes) -> str:
        return omics.upload_read_set_part(
            sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1, payload=body
        )["checksum"]

    stale = send(first)
    current = send(second)
    assert stale != current, "two different payloads for part 1 returned the same checksum"

    parts = omics.list_read_set_upload_parts(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1"
    )["parts"]
    seen = [(p["partNumber"], p["checksum"], p["partSize"]) for p in parts]
    assert seen == [(1, current, len(second))], (
        f"after re-sending part 1 the upload lists {seen!r}, expected only the replacement "
        f"({len(second)} bytes)"
    )

    got = _refusal(
        lambda: omics.complete_multipart_read_set_upload(
            sequenceStoreId=store_id,
            uploadId=upload_id,
            parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": stale}],
        )
    )
    assert got == ("ValidationException", _PART_MISSING), (
        f"completing with the replaced part's checksum got {got!r}"
    )
    assert upload_id in _open_upload_ids(omics, store_id), (
        "the refused completion closed the upload instead of leaving it in progress"
    )
    created = _read_set_ids(omics, store_id)
    assert created == set(), f"the refused completion registered read sets {sorted(created)!r}"

    # restore: the identical completion with the current checksum is accepted
    read_set_id = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id,
        uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": current}],
    )["readSetId"]

    def drop_read_set() -> None:
        errors = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id]).get("errors", [])
        left = [e for e in errors if e.get("code") != "ResourceNotFoundException"]
        if left:
            raise AssertionError(f"read set deletion reported {left!r}")

    ctx.on_cleanup(drop_read_set)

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

    body = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert gzip.decompress(body) == _SECOND, (
        f"the read set holds {gzip.decompress(body)!r}, not the replacement part's reads"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
