"""complete-read-set-upload-wrong-part-checksum-rejected."""
from __future__ import annotations

import base64
import gzip
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "complete-read-set-upload-wrong-part-checksum-rejected"
GROUP = "data-plane"
SERVICES = ["omics"]


def _reads() -> bytes:
    """A small gzipped FASTQ of four fixed reads."""
    bases = "GATTACAGGC" * 5
    lines = [f"@frag{n}\n{bases}\n+\n{'H' * len(bases)}\n" for n in range(4)]
    return gzip.compress("".join(lines).encode(), mtime=0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_read_set(omics, store_id: str, read_set_id: str) -> None:
    """Delete the read set and wait until the store no longer holds it, so the store can go."""
    omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
    for _ in range(30):
        try:
            meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if meta["status"] == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"read set still {meta['status']!r} after its delete")


def _uploads(omics, store_id: str) -> set[str]:
    ids: set[str] = set()
    kwargs = {"sequenceStoreId": store_id}
    while True:
        page = omics.list_multipart_read_set_uploads(**kwargs)
        ids.update(u["uploadId"] for u in page.get("uploads", []))
        if not page.get("nextToken"):
            return ids
        kwargs["nextToken"] = page["nextToken"]


def _read_sets(omics, store_id: str) -> set[str]:
    ids: set[str] = set()
    for page in omics.get_paginator("list_read_sets").paginate(sequenceStoreId=store_id):
        ids.update(r["id"] for r in page.get("readSets", []))
    return ids


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Completing an upload with a part checksum that is not the uploaded part's is refused and
    creates no read set; the same upload then completes with the real checksum and serves the bytes.
    """
    omics = ctx.client("omics")
    store = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-behav-cksum-"), tags={"sim2real": CHECK}
    )
    store_id = store["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id),
                             "ResourceNotFoundException"))

    upload = omics.create_multipart_read_set_upload(
        sequenceStoreId=store_id,
        sourceFileType="FASTQ",
        subjectId="cksum-subject",
        sampleId="cksum-sample",
        name=ctx.unique_name("sim2real-behav-cksumrs-"),
        tags={"sim2real": CHECK},
    )
    upload_id = upload["uploadId"]
    ctx.on_cleanup(_teardown(
        lambda: omics.abort_multipart_read_set_upload(sequenceStoreId=store_id, uploadId=upload_id),
        "ResourceNotFoundException", "NotSupportedOperationException",
    ))

    payload = _reads()
    part = omics.upload_read_set_part(
        sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1,
        payload=payload,
    )
    real = part["checksum"]
    # A well-formed checksum of different bytes, so only its value is wrong.
    wrong = base64.b64encode(hashlib.sha256(payload + b"x").digest()).decode()
    assert wrong != real, "the substitute checksum unexpectedly equals the uploaded part's"

    code, message = _refusal(lambda: omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": wrong}],
    ))
    expected = (
        "One or more of the specified parts could not be found. The part might not have been "
        "uploaded, or the specified checksum might not have matched the part's checksum"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"completing with a wrong part checksum gave {(code, message)!r}"
    )

    assert _read_sets(omics, store_id) == set(), "a refused completion still created a read set"
    assert upload_id in _uploads(omics, store_id), (
        "the upload is no longer listed as in progress after its completion was refused"
    )

    done = omics.complete_multipart_read_set_upload(
        sequenceStoreId=store_id, uploadId=upload_id,
        parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": real}],
    )
    read_set_id = done["readSetId"]
    ctx.on_cleanup(lambda: _delete_read_set(omics, store_id, read_set_id))

    status, meta = None, {}
    cap_s = 240.0
    timeout_s = _budget_s(ctx, cap_s, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        status = meta["status"]
        if status != "PROCESSING_UPLOAD" or time.monotonic() > deadline:
            break
        time.sleep(2)
    if status == "PROCESSING_UPLOAD" and timeout_s < cap_s:
        raise TimeoutError(
            "read set ended 'PROCESSING_UPLOAD': the run budget ended first; not graded"
        )
    assert status == "ACTIVE", f"read set ended {status!r}: {meta.get('statusMessage')!r}"

    body = omics.get_read_set(sequenceStoreId=store_id, id=read_set_id, partNumber=1)["payload"].read()
    assert hashlib.sha256(body).hexdigest() == hashlib.sha256(payload).hexdigest(), (
        f"GetReadSet returned {len(body)} bytes that differ from the {len(payload)} uploaded"
    )
    assert _read_sets(omics, store_id) == {read_set_id}, (
        f"the store lists {sorted(_read_sets(omics, store_id))!r}, expected only the completed set"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
