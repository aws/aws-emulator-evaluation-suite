"""get-read-set-after-batch-delete-not-found."""
from __future__ import annotations

import gzip
import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-read-set-after-batch-delete-not-found"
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


def _purge(omics, store_id: str, read_set_id: str) -> None:
    """Delete the read set, then wait until it is gone so its store can be deleted."""
    omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[read_set_id])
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
    raise AssertionError(f"read set still {status!r} after its delete")


def _wait_active(omics, store_id: str, read_set_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        meta = omics.get_read_set_metadata(sequenceStoreId=store_id, id=read_set_id)
        if meta["status"] != "PROCESSING_UPLOAD" or time.monotonic() > deadline:
            return meta
        time.sleep(2)


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, never under half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetReadSet serves an uploaded read set's bytes, and once BatchDeleteReadSet removes it the
    same read is refused as not found while a sibling read set in the store still serves its bytes.
    """
    omics = ctx.client("omics")
    store_id = omics.create_sequence_store(
        name=ctx.unique_name("sim2real-behav-rsdel-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_sequence_store(id=store_id),
                             "ResourceNotFoundException"))

    payloads, ids = {}, []
    for label, bases in (("gone", "CCGTTAAGCT" * 6), ("kept", "AGGTCCATGA" * 6)):
        text = "".join(f"@{label}{n}\n{bases}\n+\n{'E' * len(bases)}\n" for n in range(3))
        data = gzip.compress(text.encode(), mtime=0)
        upload_id = omics.create_multipart_read_set_upload(
            sequenceStoreId=store_id, sourceFileType="FASTQ", subjectId=f"{label}-subject",
            sampleId=f"{label}-sample", name=ctx.unique_name(f"sim2real-behav-{label}-"),
            tags={"sim2real": CHECK},
        )["uploadId"]
        part = omics.upload_read_set_part(
            sequenceStoreId=store_id, uploadId=upload_id, partSource="SOURCE1", partNumber=1,
            payload=data,
        )
        rs_id = omics.complete_multipart_read_set_upload(
            sequenceStoreId=store_id, uploadId=upload_id,
            parts=[{"partNumber": 1, "partSource": "SOURCE1", "checksum": part["checksum"]}],
        )["readSetId"]
        ctx.on_cleanup(lambda rid=rs_id: _purge(omics, store_id, rid))
        payloads[rs_id] = data
        ids.append(rs_id)
    gone, kept = ids

    for rs_id in ids:
        timeout_s = _budget_s(ctx, 240.0, 90)
        meta = _wait_active(omics, store_id, rs_id, timeout_s)
        if meta["status"] == "PROCESSING_UPLOAD" and timeout_s < 240.0:
            raise TimeoutError(
                "read set ended 'PROCESSING_UPLOAD': the run budget ended first; not graded"
            )
        assert meta["status"] == "ACTIVE", (
            f"read set ended {meta['status']!r}: {meta.get('statusMessage')!r}"
        )
        body = omics.get_read_set(sequenceStoreId=store_id, id=rs_id, partNumber=1)["payload"].read()
        assert hashlib.sha256(body).digest() == hashlib.sha256(payloads[rs_id]).digest(), (
            f"GetReadSet returned {len(body)} bytes, not the {len(payloads[rs_id])} uploaded"
        )

    result = omics.batch_delete_read_set(sequenceStoreId=store_id, ids=[gone])
    assert result.get("errors", []) == [], f"BatchDeleteReadSet reported {result['errors']!r}"

    # The delete may take a moment to reach the read path; poll until GetReadSet refuses.
    got = ("served", "")
    timeout_s = _budget_s(ctx, 120.0, 60)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            omics.get_read_set(sequenceStoreId=store_id, id=gone, partNumber=1)["payload"].read()
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        time.sleep(2)
    if got == ("served", "") and timeout_s < 120.0:
        raise TimeoutError(
            "GetReadSet on the deleted read set still served it"
            ": the run budget ended first; not graded"
        )
    assert got == ("ResourceNotFoundException", "The specified readset does not exist."), (
        f"GetReadSet on the deleted read set answered {got!r}"
    )

    body = omics.get_read_set(sequenceStoreId=store_id, id=kept, partNumber=1)["payload"].read()
    assert body == payloads[kept], (
        f"the surviving read set now returns {len(body)} bytes, not its {len(payloads[kept])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
